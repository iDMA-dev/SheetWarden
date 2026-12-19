🌐 **English** | [Tiếng Việt](../vi/SECURITY_SPEC.md) · [← Back to README](../../README.md) · [Security Policy](../../SECURITY.md)

# Hugo Password Manager — Cryptographic & Security Specification

This specification documents the security design of this repository:
1. **Primary Production Track (`apps/bitwarden-worker` — Production Supported):** Bitwarden-compatible client-encrypted server on Cloudflare Workers + transactional **Cloudflare D1** + per-user BYO Google Drive/Sheets.
2. **Experimental 2SKD Track (`packages/crypto-core`, `packages/vault-client`, `apps/worker` — Experimental / Excluded from Production Release):** Standalone prototype using Two-Secret Key Derivation (2SKD). Excluded from production releases because `apps/worker/wrangler.toml` binds eventually consistent Cloudflare KV (`HUGO_PASS_KV`), lacks atomic CAS, and writes Sheet state separately from the KV checkpoint.

---

## Part A: Bitwarden BYO Google Sheets Server (`apps/bitwarden-worker`)

### 1. Client-Side End-to-End Encryption (Layer 1)
- Official Bitwarden clients (browser extension, desktop, mobile, CLI) perform key derivation (`PBKDF2-SHA256` 600,000+ iterations or `Argon2id`) and authenticated symmetric encryption locally before calling `/api/ciphers`, `/api/folders`, or `/api/sync`.
- Master Password, `VaultKey`, item titles, URLs, usernames, passwords, TOTP seeds, and notes are encrypted by the Bitwarden client and never leave the device in plaintext.

### 2. Key Derivation, Key Versioning & At-Rest Encryption (Layer 2)
- **Master Key Separation (`SERVER_ENC_KEY`):**
  - `SERVER_ENC_KEY` (32 bytes, validated on startup against trivial/weak values) is expanded via `HKDF-SHA256` (`salt = hugo-bw:hkdf:v2`, `info = purpose:<purpose>`) into independent keys for: `sheet`, `oauth-rt`, `oauth-cs`, `oauth-state`, `oauth-pkce`, `google-at`, `totp`, `regcode`.
  - Envelopes use `v2.gcm.<kid>.<base64url(iv)>.<base64url(ciphertext_and_tag)>` (`AES-256-GCM`, 96-bit CSPRNG IV, 128-bit authentication tag).
  - Key rotation uses `SERVER_ENC_KEY_ID` (default `k1`) and `SERVER_ENC_KEY_PREVIOUS` (`<kid>:<base64>,...`). Older `v1.gcm.*` and `v2.gcm.<oldKid>.*` rows (including nested `encryptedTotpSecret`) plus D1 OAuth secrets can be upgraded via the standalone CLI ([Migration Guide](MIGRATION_GUIDE.md)).
- **JWT Domain Separation (`JWT_SECRET`):**
  - `JWT_SECRET` (minimum 32 bytes, >= 10 distinct characters, non-placeholder) is expanded via `HKDF-SHA256` into separate signing keys for access tokens (`hugo-bw:jwt:access:v1`) and registration verification tokens (`hugo-bw:jwt:register:v1`).
  - Verification enforces `alg === 'HS256'`, `typ === 'JWT'`, Zod runtime claim schemas, trusted `iss` (`PUBLIC_BASE_URL`), `aud: 'sheetwarden-api'`, `exp`, `nbf`, `iat`, and single-use `jti` on `register_verify`.
- **Fail-Closed Google Sheet & Cache Decoding:**
  - Plaintext JSON cells, unknown envelope versions, malformed base64, invalid IV/tag, mismatched AAD, column-A row ID mismatch, duplicate ID/email rows, or cross-user ownership mismatches raise `StorageIntegrityError` without fallback.
  - Google Sheets API v4 writes strictly use `valueInputOption=RAW`.

#### Domain-Separated AAD & Key Table (`apps/bitwarden-worker`)

| Protected Artifact | Storage Location | Algorithm / Derivation | AAD / Domain Salt |
| :--- | :--- | :--- | :--- |
| `BW_Users` `data_json` | Google Sheet (`BW_Users`) | `AES-256-GCM` (HKDF `sheet`) | `hugo-bw:sheet:user:v1:<userId>` |
| `BW_Ciphers` `data_json` | Google Sheet (`BW_Ciphers`) | `AES-256-GCM` (HKDF `sheet`) | `hugo-bw:sheet:cipher:v1:<cipherId>` |
| `BW_Folders` `data_json` | Google Sheet (`BW_Folders`) | `AES-256-GCM` (HKDF `sheet`) | `hugo-bw:sheet:folder:v1:<folderId>` |
| Google OAuth Refresh Token | Cloudflare D1 (`kv_store`) | `AES-256-GCM` (HKDF `oauth-rt`) | `hugo-bw:oauth-rt:v1:<email>` |
| BYO Google OAuth Client Secret | Cloudflare D1 (`kv_store`) | `AES-256-GCM` (HKDF `oauth-cs`) | `hugo-bw:oauth-cs:v1:<email>` |
| Pre-auth OAuth Client Secret | Cloudflare D1 (`kv_store`) | `AES-256-GCM` (HKDF `oauth-state`) | `hugo-bw:oauth-state-cs:v1:<state>` |
| OAuth PKCE `code_verifier` | Cloudflare D1 (`kv_store`) | `AES-256-GCM` (HKDF `oauth-pkce`) | `hugo-bw:oauth-pkce:v1:<state>` |
| Google User Access Token Cache | Cloudflare D1 (`kv_store`) | `AES-256-GCM` (HKDF `google-at`) | `hugo-bw:google-at:v2:<sha256(email\|oauthClientId\|spreadsheetId)>` |
| Google SA Access Token Cache | Cloudflare D1 (`kv_store`) | `AES-256-GCM` (HKDF `google-at`) | `hugo-bw:google-at:v2:sa:<sha256(saEmail\|spreadsheetId)>` |
| 8-Char Registration Code | Cloudflare D1 (`kv_store`) | `AES-256-GCM` (HKDF `regcode`) | `hugo-bw:regcode:v1:<email>` |
| Account 2FA TOTP Secret | Google Sheet (`BW_Users`) | `AES-256-GCM` (HKDF `totp`) | `hugo-bw:totp:v1:<userId>` |
| Client `masterPasswordHash` | Google Sheet (`BW_Users`) | `PBKDF2-SHA256` (100,000 iters) | `hugo-bw:pw:v1:<salt>` |

### 3. Sheet+Vault Write Serialization, Lease Fencing, Non-Shifting Tombstones & Maintenance Controls
- **Decoupled Revision Tracking & Ordered Sheet+Vault Write Locks (`src/security/locks.ts`, `src/storage/google-sheets.ts`):**
  - Vault item/folder/import writes call KV-only `bumpUserRevision(kv, userId)` (atomic `putIfAbsent`/`compareAndSwap` loop on `bw:revision_date:<userId>`) and never rewrite `BW_Users`.
  - All mutating folder/cipher/import operations, user registration, `BW_Users` security writes, and Sheet rebinds/disconnects acquire ordered D1 leases over BOTH `bw:lock:vault:<userId>` and `bw:lock:sheet:<spreadsheetId>` via `withVaultWriteLock`. Leases renew via periodic heartbeat when operations exceed the 20s lease window, and `GoogleSheetsBitwardenAdapter.withWriteGuard(() => lease.assertHeld())` fences every Sheets write immediately before HTTP commit (`VaultWriteLockLostError` -> `503`), preventing stale workers from committing after lease expiration.
  - Row deletions overwrite column A in-place with `TOMBSTONE_ROW_ID` (`__DELETED__`) via `/values:batchUpdate` instead of calling `deleteDimension`, so existing row indices never shift across accounts sharing one Service Account Spreadsheet.
  - Security mutations re-read `freshUser` inside the lock and verify `assertActiveSheetBinding` (`409`) plus `securityStamp` + `authGeneration` (`401`).
- **Exhaustive Maintenance Freeze, In-Flight Drain & Google Sheets Atomicity Boundary:** Setting `MAINTENANCE_READ_ONLY=true` returns `503` + `Retry-After: 60` across all mutating endpoints (including `/api/accounts/register`, `/portal/auth/google`, `/portal/auth/google/start`, `/portal/auth/google/callback`, `/portal/api/registration-code`, `/portal/api/owner/verify`, `/portal/api/disconnect`, and all vault/account mutations), while keeping login/sync reads operational (skipping lazy D1 binding writes). `migrateLegacySheetEncryption` and `restoreSheetFromMigrationBackup` acquire `bw:lock:sheet:<spreadsheetId>` (automatically draining any in-flight Worker write before snapshotting) and verify row IDs + original cell values before each chunk (`CONCURRENT_MODIFICATION` abort). Google Sheets `/values:batchUpdate` is atomic per single request, not across separate read+write calls, so direct manual edits in Google Sheets UI are prohibited during maintenance.
- **Session Generation & Token-Family-Scoped Refresh:**
  - Password change, KDF change, and 2FA recovery increment `authGeneration`, rotate `securityStamp`, revoke all devices and `bw:rt:*` indexes, and clear remembered-2FA tokens on 2FA disable/recovery.
  - Refresh claims `bw:rt:<hash>` atomically via `kv.consumeOnce` and rotates device state via `kv.compareAndSwap` in D1. Reuse or CAS conflict invokes `revokeDeviceFamilyIfMatching(kv, dKey, expectedFamilyId, DEVICE_TTL_SEC)` so replaying an older family's token cannot evict a newly authenticated `tokenFamilyId` on the same `deviceIdentifier`.
- **Atomic TOTP Anti-Replay, Rate Limits & Hash-Chained Audit:**
  - `migrations/0002_security_state.sql` backs `rate_limits` (`ip`, `acct`, `ip_acct`) and `security_audit_logs` in D1; TOTP counters use `putIfAbsent`; registration codes and `register_verify` `jti` claims consume atomically via `consumeOnce`/`compareAndSwap`.

### 4. Strict Pending-Owner Lockdown & Write-Verified OAuth Reconnect
- **Google OIDC `sub` Binding, Write Probe (`canWriteSheetWithToken`) & Pending Lockdown:** OAuth callback requires `email_verified === true`, validates `id_token` (`iss`, `aud`, `email_verified`, `exp`, `sub`), binds `bw:binding:sub:<subId>`, and checks `capabilities.canEdit` + `GET`/`PUT BW_Users!A1:C1` inside `bw:lock:sheet:<spreadsheetId>` before replacing credentials on an existing binding. While a legacy registered binding lacks `googleSub`, active OAuth credentials remain untouched and the Portal session is locked down (`403` on `/portal/api/hint`, `/portal/api/disconnect`, Drive listings, create-vault, select-sheet, registration-code), permitting only `/portal/api/me`, `/portal/api/owner/kdf`, `/portal/api/owner/verify`, and `/portal/api/logout`. `GET /portal/api/owner/kdf` reads the vault's exact KDF config (PBKDF2 iterations or Argon2id parameters) via `readActiveSheetUserWithFallback` so Portal UI (`/portal/assets/kdf.js`) can verify Master Password even when the prior Google OAuth token was revoked.
- **Required 8-Char Registration Code (`ALLOW_SAME_IP_REGISTRATION=false` default):** Signups require pasting the 8-character Portal code into Bitwarden's `Name` field unless `ALLOW_SAME_IP_REGISTRATION=true` is explicitly enabled.
- **Portal CSRF, CSP & Per-Item Sheet Rebind Parity:**
  - Externalized `PORTAL_CSS`/`PORTAL_JS` run under strict CSP (`script-src 'self'; style-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'none'`) with zero `unsafe-inline` and zero `innerHTML =`.
  - Portal mutations enforce `Origin`, `Sec-Fetch-Site`, `X-Portal-CSRF`, and session `expiresAt`.
  - Switching a registered account's Sheet (or switching OAuth client on the same Sheet) hashes Bitwarden PBKDF2-SHA256 `masterPasswordHash` locally in the browser, verifies against the **current** Sheet inside `withVaultWriteLock`, checks target identity, and enforces strict **per-folder and per-cipher parity** (`409` if any folder or cipher is missing or older).

---

## Part B: Experimental 2SKD Track (`packages/crypto-core`, `packages/vault-client`, `apps/worker`)

> **Status: Experimental / Not Production-Ready.** Excluded from production release because `apps/worker/wrangler.toml` binds eventually consistent Cloudflare KV (`HUGO_PASS_KV`), which lacks atomic CAS and splits Sheet mutations from checkpoint writes. Retained in the repository only for offline cryptographic library research (`packages/crypto-core` Argon2id + AES-256-GCM + `wipeBytes()` best-effort cleanup).

---

## Threat Matrix (Production Track — `apps/bitwarden-worker`)

| Threat / Compromise | Confidentiality | Integrity | Availability |
| :--- | :--- | :--- | :--- |
| Sheet read-only attacker | Protected (E2EE + `v2.gcm.*`) | Unaffected | Unaffected |
| Sheet write attacker (no `SERVER_ENC_KEY`) | Protected (E2EE + `v2.gcm.*`) | Cell tampering, row swaps, and forged auth/2FA fail (`StorageIntegrityError`); full-Sheet rollback undetected from Sheet alone | Row deletion causes sync/availability loss without backups |
| Worker / `SERVER_ENC_KEY` attacker | Layer-1 item secrets stay protected; metadata & auth verifiers exposed | Can forge Layer-2 `v2.gcm.*` wrappers, not Layer-1 ciphertexts | Operator can deny access |
| Cloudflare D1 attacker | OAuth/PKCE/Google tokens encrypted under `SERVER_ENC_KEY`; audit/rate-limit hashes readable | Rate limits/bindings affected, though Sheet GCM envelopes stay protected by `SERVER_ENC_KEY` | Sessions invalidated; users must re-auth Portal |
| Client / Device attacker | Unlocked vault keys/tokens on compromised device exposed | Can mutate vault items until device/generation revoked | Can delete vault items |
