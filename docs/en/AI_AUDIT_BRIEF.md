🌐 **English** | [Tiếng Việt](../vi/AI_AUDIT_BRIEF.md) · [← Back to README](../../README.md) · [Security Spec](SECURITY_SPEC.md)

# Hugo Password Manager (SheetWarden) — AI Security & Architecture Audit Brief

This document packages the current hardened security rules, trust boundaries, cryptographic invariants, source code map, and explicit architectural limitations for **Hugo Password Manager** (`iDMA-dev/SheetWarden`).

> **Release Scope:** Only **`apps/bitwarden-worker`** (backed by transactional Cloudflare D1) is production-supported. The experimental 2SKD worker (`apps/worker`) binds eventually consistent Cloudflare KV (`HUGO_PASS_KV`), lacks atomic CAS primitives, and is explicitly excluded from production releases.

---

## 1. Architecture & Trust Boundaries (`apps/bitwarden-worker`)

```
┌─────────────────────────────────────┐
│   Official Bitwarden Clients        │
│ (Desktop / Chrome Ext / Mobile/CLI) │
│ • Local PBKDF2-SHA256 (600k+) or    │
│   Argon2id key derivation           │
│ • Client-side E2EE of vault items   │
│ • Sends ONLY masterPasswordHash &   │
│   client-encrypted ciphertexts      │
└──────────────────┬──────────────────┘
                   │ HTTPS (TLS)
                   ▼
┌─────────────────────────────────────┐
│ Cloudflare Worker (apps/bitwarden-  │
│ worker) + Cloudflare D1 (kv_store,  │
│ rate_limits, security_audit_logs)   │
│ • Fail-closed secret validation     │
│ • Streaming 413 body limit + Zod v4 │
│ • D1 user security lock + decoupled │
│   monotonic revision counter        │
│ • HKDF purpose-keyed v2.gcm.<kid>   │
│   fail-closed Layer-2 encryption    │
│ • Family-scoped refresh rotation    │
│ • Browser-bound PKCE + OIDC sub +   │
│   client-PBKDF2 Sheet rebind guard  │
└──────────────────┬──────────────────┘
                   │ HTTPS (Google OAuth drive.file)
                   ▼
┌─────────────────────────────────────┐
│ Each User's Own Google Drive/Sheet  │
│ • Tabs: BW_Users, BW_Ciphers,       │
│   BW_Folders, BW_AuditLogs          │
│ • data_json cells hold v2.gcm.<kid> │
│   wrapping Bitwarden E2EE payloads  │
└─────────────────────────────────────┘
```

### Trust Boundaries & Realistic Guarantees
1. **Google Sheet Read-Only Compromise:** Sees random UUIDs, timestamps, pseudonymized IP hashes (`BW_AuditLogs`), and `v2.gcm.<kid>` ciphertexts wrapping Bitwarden E2EE payloads. No vault secrets or encrypted user records can be read.
2. **Google Sheet Write Compromise (Without `SERVER_ENC_KEY`):** Cannot forge valid `BW_Users`, `BW_Ciphers`, or `BW_Folders` rows, alter `masterPasswordHash`, disable 2FA, tamper with `securityStamp`, or induce plaintext fallback (`StorageIntegrityError` fails closed). **Explicit limit:** Deleting rows or restoring an entire Sheet in-place to an earlier valid encrypted snapshot cannot be detected solely from the Sheet.
3. **Worker Operator / `SERVER_ENC_KEY` Compromise (Layer-1 E2EE):** Layer-1 item payloads (`name`, `username`, `password`, `notes`, `uris`, `totp`, `fields`, `key`, `sshKey`) stay Bitwarden client-encrypted. However, the server sees normalized email addresses, Google OIDC `sub`, timestamps, UUIDs, IP hashes, OAuth/Sheet bindings, and `masterPasswordHash` pre-auth verifiers.
4. **Cloudflare D1 Compromise:** Stored OAuth secrets, PKCE verifiers, and Google access tokens remain encrypted (`v2.gcm.*` with `SERVER_ENC_KEY`).

---

## 2. Hardened Security Controls & Invariants

- **Fail-Closed Storage & Safe Chunked CLI Rotation (`src/storage/google-sheets.ts`, `migration.ts`, `src/cli/migrate-sheet.ts`):** When `ENCRYPT_SHEET_AT_REST` is enabled (enforced on startup unless `ALLOW_UNENCRYPTED_SHEET_IN_DEV=true`), plaintext cells, malformed base64, invalid IV/tag, unknown envelope versions, mismatched column-A row IDs, duplicate row IDs/emails, or cross-user ownership mismatches fail closed with `StorageIntegrityError`. Deletes clear rows in place (`__DELETED__`) rather than shifting indices via `deleteDimension`. Standalone bundled CLI (`scripts/migrate-sheet-encryption.mjs`) upgrades plaintext, `v1.gcm.*`, and `v2.gcm.<oldKid>.*` rows (including nested `encryptedTotpSecret`) under `bw:lock:sheet:<spreadsheetId>` coordination (draining in-flight writes before snapshotting) with per-chunk pre-write row-ID/cell verification (`CONCURRENT_MODIFICATION`), paired with `MAINTENANCE_READ_ONLY=true` write-freeze (covering all write routes including `/api/accounts/register` and OAuth `/portal/auth/google*`), `--restore` / `restoreSheetFromMigrationBackup()`, and `rotateKvEncryptedSecrets()`.
- **Decoupled Revision & Ordered Sheet+Vault Write Serialization (`src/app.ts`, `src/security/locks.ts`):** Vault CRUD updates only D1 `bw:revision_date:<userId>` (`bumpUserRevision`), never rewriting `BW_Users`. All folder/cipher/import writes, registrations, `BW_Users` security writes, and Sheet rebinds/disconnects serialize in lexicographical order across BOTH `bw:lock:vault:<userId>` and `bw:lock:sheet:<spreadsheetId>`, renew leases via heartbeat, verify `lease.assertHeld()` before every Sheets commit (`VaultWriteLockLostError` -> `503`), and check `assertActiveSheetBinding` (`409`); security writes re-read `freshUser` and verify `securityStamp` + `authGeneration` (`401`).
- **Key Versioning & HKDF Domain Separation (`src/security/crypto.ts`, `src/security/jwt.ts`):** `SERVER_ENC_KEY` supports keyring rotation (`SERVER_ENC_KEY_ID`, `SERVER_ENC_KEY_PREVIOUS`) and HKDF-SHA256 purpose keys (`sheet`, `oauth-rt`, `oauth-cs`, `oauth-state`, `oauth-pkce`, `google-at`, `totp`, `regcode`). `JWT_SECRET` (>= 32 bytes) uses HKDF separation for `access` and `register_verify` tokens.
- **Family-Scoped Refresh & Security Resets (`src/security/sessions.ts`, `src/app.ts`):** `BwDeviceRecord` binds `securityStamp`, `authGeneration`, and `tokenFamilyId`. Refresh uses `consumeOnce` + `compareAndSwap` and `revokeDeviceFamilyIfMatching` so stale-family replays reject `400` without revoking newer sessions on the same `deviceIdentifier`. Password/KDF/2FA recovery revokes all user sessions and increments `authGeneration`.
- **Strict Pending-Owner Lockdown & Write-Verified Reconnect (`src/portal/routes.ts`, `ui.ts`, `assets.ts`, `storage/google-drive.ts`):** Requires 8-character Portal code pasted into `Name` on signup by default (`ALLOW_SAME_IP_REGISTRATION=false`), binds Google OIDC `sub` (`bw:binding:sub:<subId>`), probes write access (`capabilities.canEdit` + `GET`/`PUT BW_Users!A1:C1`) before replacing OAuth credentials, locks down Portal sessions when a legacy registered binding lacks `googleSub` (`403` on hint, disconnect, Drive browsing, Sheet actions, reg code until `/portal/api/owner/verify` succeeds), enforces browser-bound PKCE `S256` OAuth, strict CSRF/CSP, and per-folder/per-cipher parity (`409`) on Sheet rebinding.
- **Body Limits, Zod v4 & Atomic D1 Tests (`src/security/body-limit.ts`, `validation.ts`, `rate-limit.ts`, `storage/d1-kv.ts`, `tests/d1-real-sqlite.test.ts`):** Streaming `413` caps, prototype-pollution-safe JSON parsing, KDF caps, atomic D1 rate limits/audit chains (`0002_security_state.sql`), verified against real `node:sqlite` (`DatabaseSync`).

---

## 3. Complete Source Code Map

### Primary Production Track (`apps/bitwarden-worker`)
- [`apps/bitwarden-worker/src/index.ts`](../../apps/bitwarden-worker/src/index.ts) & [`app.ts`](../../apps/bitwarden-worker/src/app.ts) — Entrypoint, Bitwarden routes, `MAINTENANCE_READ_ONLY`, `withVaultWriteLock`, KV-only `bumpUserRevision`, family-scoped refresh.
- [`apps/bitwarden-worker/src/portal/routes.ts`](../../apps/bitwarden-worker/src/portal/routes.ts), [`ui.ts`](../../apps/bitwarden-worker/src/portal/ui.ts), [`assets.ts`](../../apps/bitwarden-worker/src/portal/assets.ts) — OIDC `sub` binding, `drive.file` pre-flight check, `/portal/api/owner/verify`, PKCE + browser-bound OAuth, CSRF, CSP, client PBKDF2 rebind UI + per-item parity checks.
- [`apps/bitwarden-worker/src/security/`](../../apps/bitwarden-worker/src/security/) — `secrets.ts`, `locks.ts` (`withVaultWriteLock`), `crypto.ts`, `jwt.ts`, `body-limit.ts`, `validation.ts`, `cors.ts`, `rate-limit.ts`, `sessions.ts` (`revokeDeviceFamilyIfMatching`), `audit.ts`.
- [`apps/bitwarden-worker/src/storage/`](../../apps/bitwarden-worker/src/storage/) — `google-sheets.ts`, `google-drive.ts` (`sub` cross-validation), `schemas.ts`, `errors.ts`, `migration.ts` (`rotateToActiveKey`, chunk verification, `restoreSheetFromMigrationBackup`, `rotateKvEncryptedSecrets`), `d1-kv.ts`, `memory.ts`.
- [`apps/bitwarden-worker/src/cli/migrate-sheet.ts`](../../apps/bitwarden-worker/src/cli/migrate-sheet.ts) & [`scripts/migrate-sheet-encryption.mjs`](../../apps/bitwarden-worker/scripts/migrate-sheet-encryption.mjs) — Standalone bundled Node migration & rotation CLI.
- [`apps/bitwarden-worker/migrations/`](../../apps/bitwarden-worker/migrations/) — `0001_init.sql` & `0002_security_state.sql`.
- [`apps/bitwarden-worker/tests/`](../../apps/bitwarden-worker/tests/) — Protocol, BYO multi-user, D1 KV mock, real SQLite D1 (`d1-real-sqlite.test.ts`), and 26-scenario security regression suites.

### Experimental / Non-Production Modules
- [`packages/crypto-core/`](../../packages/crypto-core/) — Shared RFC 6238 TOTP, AES-256-GCM, and 2SKD Argon2id/HKDF primitives.
- [`packages/shared-types/`](../../packages/shared-types/) — Strict Zod v4 schemas.
- [`packages/vault-client/`](../../packages/vault-client/) & [`apps/worker/`](../../apps/worker/) — Experimental 2SKD track (**excluded from production release** due to Cloudflare KV eventual consistency).

---

## 4. Residual Architectural Limits (Honest Disclosures)

1. **In-Place Full-Sheet Rollback:** Without an external monotonic ledger per row/snapshot, restoring an entire Sheet in-place to an older encrypted backup cannot be detected from Sheet rows alone.
2. **Metadata Visibility:** Server observes normalized emails, Google OIDC `sub`, UUIDs, timestamps, pseudonymized IP hashes, and Sheet bindings.
3. **JavaScript Memory Lifetime:** `wipeBytes()` clears typed array buffers best-effort; V8 immutable strings and GC copies cannot be guaranteed scrubbed.
4. **Google Account Deletion Risk:** Google account compromise can delete Drive files; users must keep Bitwarden encrypted `.json` backups.
5. **Experimental 2SKD Scope:** `apps/worker` must not be deployed to production on Cloudflare KV.
