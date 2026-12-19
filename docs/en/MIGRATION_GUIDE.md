🌐 **English** | [Tiếng Việt](../vi/MIGRATION_GUIDE.md) · [← Back to README](../../README.md) · [Security Spec](SECURITY_SPEC.md)

# Migration & Deployment Guide — Security Hardening Upgrade

This guide covers upgrading an existing **Hugo Password Manager (SheetWarden)** production deployment (`apps/bitwarden-worker`) safely without data loss.

> **Experimental 2SKD Track Notice:** `apps/worker` (2SKD) is **excluded from production releases** (due to Cloudflare KV eventual consistency) and is not supported for production upgrades.

---

## 1. D1 Database Migration (`apps/bitwarden-worker`)

Apply D1 migrations ([`0001_init.sql`](../../apps/bitwarden-worker/migrations/0001_init.sql) and [`0002_security_state.sql`](../../apps/bitwarden-worker/migrations/0002_security_state.sql)) before deploying the updated Worker:

```bash
# Local preview/dev D1
npx wrangler d1 migrations apply DB --local --config apps/bitwarden-worker/wrangler.local.toml

# Production D1
npx wrangler d1 migrations apply DB --remote --config apps/bitwarden-worker/wrangler.local.toml
```

---

## 2. Required Secrets & Environment Variables

Before deploying, verify every required setting passes fail-closed startup validation (`src/security/secrets.ts`):

1. **`JWT_SECRET` (required, >= 32 bytes, >= 10 distinct chars, non-placeholder):**
   ```bash
   openssl rand -base64 32 | npx wrangler secret put JWT_SECRET --config apps/bitwarden-worker/wrangler.local.toml
   ```
   Rotating `JWT_SECRET` invalidates existing access JWTs; Bitwarden clients automatically re-authenticate.

2. **`SERVER_ENC_KEY` (required, 32-byte base64 key, non-trivial):**
   Production requires `ENCRYPT_SHEET_AT_REST=true` (setting `false` fails closed unless `ALLOW_UNENCRYPTED_SHEET_IN_DEV=true` locally).

3. **`PUBLIC_BASE_URL` (required in production, HTTPS):**
   Set `PUBLIC_BASE_URL` (e.g., `https://pass.example.com`) so OAuth redirect URIs and JWT `iss` claims never depend on untrusted `Host` headers. Leave `ALLOW_INSECURE_HTTP` unset/false in production.

4. **`ALLOW_SAME_IP_REGISTRATION` (defaults to `"false"`):**
   In production, leave `ALLOW_SAME_IP_REGISTRATION="false"` so every signup must enter the 8-character Portal registration code in Bitwarden's `Name` field.

5. **`ALLOWED_BW_ORIGINS` (optional):**
   Exact HTTPS origins (comma-separated) for custom web vaults if needed. Never use wildcards.

---

## 3. Migrating Legacy Plaintext Google Sheets (`apps/bitwarden-worker`)

Fail-closed storage decoding rejects plaintext JSON cells when encryption is enabled. Any legacy plaintext Sheet must be upgraded once using the standalone bundled Node CLI:

1. Rebuild CLI bundle if running from source (committed prebuilt file is ready to run):
   ```bash
   npm run build:cli -w @hugo-pass/bitwarden-worker
   node apps/bitwarden-worker/scripts/migrate-sheet-encryption.mjs --help
   ```
2. Export an encrypted Bitwarden `.json` backup from your client first.
3. Run the migration CLI (`scripts/migrate-sheet-encryption.mjs`) with:
   - `GOOGLE_SPREADSHEET_ID`
   - `GOOGLE_SERVICE_ACCOUNT_EMAIL`
   - `GOOGLE_PRIVATE_KEY`
   - `SERVER_ENC_KEY`
   - `CONFIRM_MIGRATION=YES` *(safety gate; refuses to run if missing)*
4. The CLI automatically writes a `0600` pre-write backup (`sheet-backup-<timestamp>.json`) before encrypting rows to `v2.gcm.<activeId>.*`. Inspect and delete temporary backup files once verified (never commit them).

For BYO Google OAuth deployments where the Worker manages user Sheets via per-user OAuth tokens, invoke `migrateLegacySheetEncryption()` programmatically with `authMode: 'oauth-refresh'`, `confirmMigration: true`, and `rotateToActiveKey: true`.

---

## 4. Read-Only Maintenance Window `SERVER_ENC_KEY` Rotation (`v1.gcm` & `v2.gcm.<oldKid>` -> `v2.gcm.<activeId>`)

Rotating keys on live vaults requires a **short write-freeze maintenance window** (`MAINTENANCE_READ_ONLY=true`) so concurrent Bitwarden writes cannot race with Sheet snapshots between read and batch write. Never remove an old key from `SERVER_ENC_KEY_PREVIOUS` until staging + live verification (login + 2FA + `/api/sync`) passes cleanly!

1. **Generate a new 32-byte key:** `openssl rand -base64 32`.
2. **Stage the new keyring alongside `SERVER_ENC_KEY_PREVIOUS`:**
   - `SERVER_ENC_KEY` = `<NEW_BASE64_KEY>`
   - `SERVER_ENC_KEY_ID` = `k2`
   - `SERVER_ENC_KEY_PREVIOUS` = `k1:<OLD_BASE64_KEY>` (comma-separated `<kid>:<base64>` list)
3. **Freeze writes and drain in-flight operations (`MAINTENANCE_READ_ONLY=true`):**
   - Deploy/enable `MAINTENANCE_READ_ONLY=true`. Reads (`GET /api/sync`, logins, `prelogin`, `/health`) continue working while all mutating routes (including `/api/accounts/register`, `GET /portal/auth/google`, and `GET /portal/auth/google/callback`) return `503` with `Retry-After: 60`.
   - **Drain in-flight writes before snapshotting:** Either pass the Worker's D1 `kv` to `migrateLegacySheetEncryption()` (which acquires `bw:lock:sheet:<spreadsheetId>` and waits automatically for any active write lease to finish) or confirm `active_locks = 0` in production D1 before running the standalone CLI (`MemoryKVStore`):
     ```bash
     npx wrangler d1 execute sheetwarden-db --remote --command "SELECT COUNT(*) AS active_locks FROM kv_store WHERE k LIKE 'bw:lock:sheet:%' AND (expires_at IS NULL OR expires_at > (unixepoch() * 1000))"
     ```
   - Do **not** edit the Google Sheet manually in the Google Sheets web UI during maintenance: Google Sheets API `/values:batchUpdate` is atomic within one HTTP call, not across separate read+write calls.
4. **Run chunked, pre-write verified Sheet rotation (`BW_Users`, `BW_Folders`, `BW_Ciphers`, nested TOTP secrets):**
   - Set `ROTATE_TO_ACTIVE_KEY=true` and `CONFIRM_MIGRATION=YES` when running `scripts/migrate-sheet-encryption.mjs` (or `rotateToActiveKey: true` in `migrateLegacySheetEncryption()`).
   - Writes run in idempotent chunks (default `50` rows) and re-verify row IDs + prior cell values before writing (`CONCURRENT_MODIFICATION` aborts immediately without overwriting if anything changed).
   - If interrupted mid-flight:
     - **Option A (Finish forward):** Simply re-run — already-rotated `v2.gcm.k2.*` rows are skipped automatically.
     - **Option B (Rollback):** Run `node apps/bitwarden-worker/scripts/migrate-sheet-encryption.mjs --restore sheet-backup-<timestamp>.json` with `CONFIRM_RESTORE=YES` (or `restoreSheetFromMigrationBackup()`).
   - Keep `sheet-backup-<timestamp>.json` securely offline until verification finishes.
5. **Rotate D1 OAuth bindings & clear stale Google token caches:**
   - Run `rotateKvEncryptedSecrets(kv, keyring)` against D1.
6. **Verify on staging/live BEFORE unfreezing & retiring old key:**
   - Test Bitwarden login, 2FA TOTP verification, and `/api/sync` end-to-end while `k1` is still in `SERVER_ENC_KEY_PREVIOUS`, then disable `MAINTENANCE_READ_ONLY=false`.
   - Test on a staging copy with `SERVER_ENC_KEY_PREVIOUS` **removed** (and confirm `--restore` / `restoreSheetFromMigrationBackup()` preserves data, login, and 2FA), wait at least 1 hour for old Portal sessions to expire, and only **then** remove `k1:<OLD_BASE64_KEY>` from production `SERVER_ENC_KEY_PREVIOUS`.

---

## 5. User-Facing Behavior Changes After Upgrade

- **Registration Code Required by Default:** Users copy the 8-character code from the Portal and paste it into the **`Name`** field in Bitwarden (`"Create account"`). The server strips the code before saving the profile.
- **Google OIDC `sub`, Write-Verified Reconnect & Pending Lockdown:** Portal OAuth binds each email to its Google account `sub` (`bw:binding:sub:<subId>`). Reconnecting verifies write access (`capabilities.canEdit` + `PUT BW_Users!A1:C1`) before replacing active credentials, and preserves the working connection with a warning if not writable. Legacy registered bindings without `sub` lock down Portal actions (`403` on hint, disconnect, Drive browsing, Sheet selection, and reg code) until Master Password verification succeeds (`POST /portal/api/owner/verify`).
- **Sheet Switching Verification & Per-Item Parity:** Switching a registered account's Sheet or creating a replacement Sheet on the Portal prompts for the user's Bitwarden Master Password (hashed locally in the browser using Bitwarden PBKDF2-SHA256), serializes against active syncs via `withVaultWriteLock`, and rejects target Sheets missing any folder/cipher or holding older versions (`409`).
- **Password / KDF / 2FA Recovery:** Revokes all active device sessions and refresh tokens; clients log in again. Disabling 2FA clears remembered-2FA tokens.
