🌐 **English** | [Tiếng Việt](SECURITY.vi.md) · [Architecture & Crypto Spec](docs/en/SECURITY_SPEC.md) · [Migration Guide](docs/en/MIGRATION_GUIDE.md)

# Security Policy — Hugo Password Manager (SheetWarden)

## Release & Architecture Scope

This repository contains two tracks:
1. **Primary Production Track (`apps/bitwarden-worker`) — Production Supported:** Bitwarden-compatible client-encrypted server backed by transactional **Cloudflare D1** + per-user Google Drive/Sheets (`drive.file`).
2. **Experimental 2SKD Track (`apps/worker`, `packages/crypto-core`, `packages/vault-client`, `packages/shared-types`) — Experimental / Excluded from Production Release:** Two-Secret Key Derivation prototype. Its Worker configuration (`apps/worker/wrangler.toml`) uses eventually consistent Cloudflare KV (`HUGO_PASS_KV`), which lacks atomic compare-and-swap and commits Sheet mutations separately from the KV checkpoint; **do not deploy `apps/worker` for production workloads**.

For detailed cryptographic specifications, AAD tables, and threat boundaries, see [docs/en/SECURITY_SPEC.md](docs/en/SECURITY_SPEC.md).

---

## Core Security Invariants (`apps/bitwarden-worker`)

1. **No Plaintext Fallback When At-Rest Encryption Is Enabled:** Storage adapters fail closed (`StorageIntegrityError`) on plaintext rows, malformed envelopes, unsupported key versions, bad IVs/tags, mismatched AADs, mismatched column-A row IDs, duplicate record IDs, or cross-user ownership mismatches. Legacy plaintext or key-rotated Sheet migration is explicit and out-of-band ([docs/en/MIGRATION_GUIDE.md](docs/en/MIGRATION_GUIDE.md)).
2. **Dual-Scope Write Serialization, Lease Fencing & Non-Shifting Tombstones (`withVaultWriteLock`):** Vault cipher/folder/import CRUD, registrations, `BW_Users` security writes, and Sheet rebinds/disconnects serialize in lexicographical lock order across both `bw:lock:vault:${userId}` and `bw:lock:sheet:${spreadsheetId}` (so multi-user Service Account Spreadsheets share the Sheet lock), extend active leases via periodic heartbeat, verify `lease.assertHeld()` immediately before every Sheets API write (`VaultWriteLockLostError` -> `503`), and tombstone deleted rows in place (`__DELETED__`) instead of shifting row indices with `deleteDimension`. Vault CRUD writes (`bumpUserRevision`) update only monotonic D1 state (`bw:revision_date:<userId>`), never `BW_Users`.
3. **Cryptographic Separation, Maintenance Freeze, Drain & Google Sheets Atomicity Boundary:** `SERVER_ENC_KEY` uses `v2.gcm.<kid>.<iv>.<ct>` with key-rotation support (`SERVER_ENC_KEY_ID`, `SERVER_ENC_KEY_PREVIOUS`) and HKDF-SHA256 domain separation (`sheet`, `oauth-rt`, `oauth-cs`, `oauth-state`, `oauth-pkce`, `google-at`, `totp`, `regcode`). Live rotation enables `MAINTENANCE_READ_ONLY=true` (`503` + `Retry-After: 60` across all mutating Bitwarden & Portal routes including `/api/accounts/register`, `/portal/auth/google`, and `/portal/auth/google/callback`), waits for `bw:lock:sheet:<id>` in-flight Worker writes to drain before snapshotting, writes idempotent chunks with pre-write row-ID/cell verification (`CONCURRENT_MODIFICATION` abort), and supports `--restore <backup.json>` / `restoreSheetFromMigrationBackup()`. Note: Google Sheets `/values:batchUpdate` is atomic within a single API call, not across separate read+write requests, so manual Sheets UI edits are prohibited during maintenance.
4. **Fail-Closed Startup Validation:** Missing, weak, or placeholder `JWT_SECRET` or `SERVER_ENC_KEY`, unencrypted production Sheet configuration (unless `ALLOW_UNENCRYPTED_SHEET_IN_DEV=true`), or non-HTTPS `PUBLIC_BASE_URL` / `BACKUP_SERVER_URL` (unless `ALLOW_INSECURE_HTTP=true`) fail closed.
5. **Full Session Invalidation & Family-Scoped Refresh Lifecycle:** Changing the master password, changing KDF parameters, or recovering 2FA increments `authGeneration`, rotates `securityStamp`, revokes all active devices and `bw:rt:*` refresh indexes, and clears remembered-2FA tokens on 2FA disable/recovery. Refresh rotation uses atomic consumption (`consumeOnce` / `compareAndSwap` in D1) and `revokeDeviceFamilyIfMatching` so token reuse revokes the matching `tokenFamilyId` without evicting a freshly re-authenticated session on the same `deviceIdentifier`.
6. **Strict Pending-Owner Lockdown & Write-Verified OAuth Reconnect:**
   - OAuth flows bind state to an HttpOnly `__Host-hugo_oauth_bind` cookie plus PKCE `S256`, enforce `email_verified === true` and `id_token` claims, bind accounts to stable Google OIDC `sub` (`bw:binding:sub:<subId>`), and perform a write probe (`capabilities.canEdit` + `PUT BW_Users!A1:C1`) under `drive.file` before overwriting existing OAuth credentials.
   - When a legacy registered binding lacks `googleSub`, active OAuth credentials are preserved and the Portal session is strictly locked down (`403` on `/portal/api/hint`, `/portal/api/disconnect`, Drive listings, Sheet creation/selection, and registration code) — permitting only `/portal/api/me`, `/portal/api/owner/kdf`, `/portal/api/owner/verify`, and `/portal/api/logout` until Master Password verification succeeds (using in-browser PBKDF2-SHA256 or Argon2id fetched from the active Sheet via `/portal/api/owner/kdf`, falling back to the newly authorized Portal OAuth session if the old refresh token was revoked).
   - Bitwarden signup requires the 8-character Portal registration code (pasted into `Name`) by default (`ALLOW_SAME_IP_REGISTRATION=false`).
   - Portal state-changing requests enforce `Origin`, `Sec-Fetch-Site`, and per-session `X-Portal-CSRF` tokens. Switching a registered account's Sheet (or OAuth client on the same Sheet) requires client-derived Bitwarden PBKDF2 `masterPasswordHash` verified against the active Sheet, enforces per-folder and per-cipher parity (`409` on missing/older items), and revokes prior sessions.
7. **Input Size Caps, Zod Runtime Validation, & Atomic Rate Limits:** Streaming body limits return `413` before JSON parsing; prototype-pollution keys (`__proto__`, `constructor`, `prototype`) are rejected; KDF parameters are bounded; rate limits, TOTP anti-replay, and registration codes execute atomically in Cloudflare D1.

---

## Honest Threat Model & Limitations

### Security Properties by Compromise Boundary

| Scenario | Confidentiality | Integrity | Availability |
| :--- | :--- | :--- | :--- |
| **Google Sheet read compromise** | Protected by client E2EE + server `AES-256-GCM` (`v2.gcm.*`). | Row reads unchanged. | Unaffected. |
| **Google Sheet write compromise (without `SERVER_ENC_KEY`)** | Vault item secrets remain confidential. | Forging/modifying encrypted rows, toggling 2FA, or swapping rows fails decryption/AAD/ID validation. **Limitation:** Deleting rows or replaying an earlier valid encrypted snapshot of the entire Sheet cannot be detected solely from the Sheet in `apps/bitwarden-worker`. | Attacker with Sheet write access can delete/corrupt rows, causing sync failure or data loss unless backups exist. |
| **Worker / `SERVER_ENC_KEY` compromise** | Layer-1 vault item payloads (`name`, `username`, `password`, `notes`, `uris`, `totp`, `fields`) remain encrypted under the user's Master Password key. Metadata described below is exposed. | Attacker with `SERVER_ENC_KEY` + Sheet write access can forge server envelopes (`v2.gcm.*`), though not client-E2EE secrets. | Compromised operator can deny service or revoke sessions. |
| **Cloudflare D1 compromise** | Stored OAuth secrets, PKCE verifiers, and Google tokens are AES-256-GCM encrypted under `SERVER_ENC_KEY`. Pseudonymized audit logs and rate-limit buckets are exposed. | Reverting D1 `bw:binding:*` or `rate_limits` requires re-auth/weakens rate controls, though Sheet GCM cells remain protected by `SERVER_ENC_KEY`. | Wiping D1 revokes Portal/device sessions and requires reconnecting Google OAuth. |
| **Google Account compromise** | Layer-1 E2EE and Layer-2 `SERVER_ENC_KEY` protect vault confidentiality unless the attacker also has `SERVER_ENC_KEY` and Master Password. | Attacker can overwrite or delete the underlying Google Sheet file. | High risk of Sheet deletion/overwrite; maintain Bitwarden encrypted exports. |
| **Client / Device compromise** | Unlocked vault keys/sessions in client memory or storage are exposed to the attacker. | Attacker can modify vault items and authenticate until sessions are revoked. | Attacker can delete items or change credentials if Master Password is known. |

### Explicit Non-Guarantees
- **Not Metadata Zero-Knowledge:** The Worker sees normalized user email addresses, Google OIDC `sub`, timestamps, record UUIDs, pseudonymized IP rate-limit/audit hashes, OAuth client bindings, spreadsheet/folder IDs, and pre-authentication verifiers (`masterPasswordHash`).
- **No Unconditional Sheet Rollback Resistance:** `apps/bitwarden-worker` detects tampering and cross-row swaps via AAD/ID validation, and Portal Sheet switching rejects stale target Sheets relative to the active Sheet, but an attacker with Drive/Sheet write access restoring an older encrypted snapshot in-place cannot be detected from the Sheet alone.
- **Best-Effort JavaScript Memory Clearing:** `wipeBytes()` zeroes mutable `Uint8Array` intermediates in `crypto-core`, but JavaScript runtimes (V8/Workers) cannot guarantee wiping immutable `string` values or garbage-collected copies.

---

## Reporting a Vulnerability

1. **Do NOT open a public GitHub issue** with exploit details.
2. Report privately via GitHub Security Advisories (`Security` -> `Report a vulnerability`) or contact the repository maintainer directly.
3. Include affected component, reproduction steps/PoC, potential impact, and suggested mitigation.

---

## Secret Management Rules

- Never commit `.dev.vars`, `wrangler.local.toml`, `*.pem`, Google Service Account JSON files, `JWT_SECRET`, `SERVER_ENC_KEY`, `SERVER_ENC_KEY_PREVIOUS`, or Cloudflare `database_id` / `account_id`.
- Always use strong random production secrets (`openssl rand -base64 32`) via `wrangler secret put`.
- Never leave `ALLOW_UNENCRYPTED_SHEET_IN_DEV=true`, `ALLOW_INSECURE_HTTP=true`, or `ALLOW_SAME_IP_REGISTRATION=true` enabled in multi-user production deployments.
