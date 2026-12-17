🌐 **English** | [Tiếng Việt](../vi/AI_AUDIT_BRIEF.md) · [← Back to README](../../README.md)

# Hugo Password Manager (SheetWarden) — AI Security & Architecture Audit Brief

This document packages the complete security rules, trust boundaries, cryptographic invariants, source code map, and known architectural trade-offs for **Hugo Password Manager** (`iDMA-dev/SheetWarden`), so any independent AI or human security auditor can evaluate the entire codebase without guessing.

---

## 1. Architecture & Trust Boundaries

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
│ worker) + Cloudflare D1 (kv_store)  │
│ • Stateless API + Web Portal UI     │
│ • PBKDF2 re-stretch (100k iters)    │
│ • AES-256-GCM Layer-2 wrapping      │
│   (ENCRYPT_SHEET_AT_REST=true)      │
│ • Encrypted OAuth tokens + 2FA TOTP │
│ • Rate limits, JWTs, reg locks      │
└──────────────────┬──────────────────┘
                   │ HTTPS (Google OAuth drive.file)
                   ▼
┌─────────────────────────────────────┐
│ Each User's Own Google Drive/Sheet  │
│ • Tabs: BW_Users, BW_Ciphers,       │
│   BW_Folders, BW_AuditLogs          │
│ • data_json cells hold v1.gcm.*     │
│   wrapping Bitwarden E2EE payloads  │
└─────────────────────────────────────┘
```

### Trust Assumptions
1. **Untrusted Google Drive / Sheet Snapshot:** An attacker obtaining read access to the user's Google Sheet sees only random UUIDs, timestamps, hashed IPs (`BW_AuditLogs`), and `v1.gcm.*` ciphertexts (`SERVER_ENC_KEY` + Bitwarden E2EE). Neither Google nor an attacker with only the Sheet can read passwords or even user metadata.
2. **Untrusted Server Operator (Layer-1 Zero-Knowledge):** Even if the Cloudflare Worker operator possesses `SERVER_ENC_KEY` and decrypts Layer-2 `v1.gcm.*` cells, all item secrets (`name`, `username`, `password`, `notes`, `uris`, `totp`, `fields`, `key`, `sshKey`) remain Bitwarden client-encrypted (`2.<iv>|<ct>|<mac>`) under the user's Master Password-derived key. Master Password is never sent to the server.
3. **Per-User Storage & BYO Google OAuth Isolation:** Every user connects their own Google Drive folder/Spreadsheet on the Web Portal (`drive.file` scope) and may optionally supply their own Google Cloud OAuth Client ID & Secret (`hugo-bw:oauth-cs:v1:<email>`).

---

## 2. Security Rules & Cryptographic Invariants

### A. Bitwarden Zero-Knowledge & Server Authentication
- **Client KDF & Prelogin:** `/identity/accounts/prelogin` and `/identity/accounts/prelogin/password` return both flat KDF keys (`kdf`, `kdfIterations`, `kdfMemory`, `kdfParallelism`) and Bitwarden 2026 `kdfSettings: { kdfType, iterations, memory, parallelism }` + `salt: null`. Unknown emails return default PBKDF2 (`0`, `600000`) to prevent account enumeration.
- **Server Password Stretching:** Client sends `masterPasswordHash` (authentication hash), stretched server-side using `PBKDF2-SHA256` (`100,000` iterations, domain `hugo-bw:pw:v1:<salt>`) + 16-byte random salt, verified in constant time (`constantTimeEqualStrings`).
- **Bitwarden 2026 Key Preservation:** Registration persists `accountKeys` (`publicKey`, `privateKey`, `signedPublicKey`, `signatureKeyPair`, `securityState`) and `keyId`; cipher sync preserves per-cipher `key` and `sshKey`.

### B. Double-Layer At-Rest Encryption & Domain-Separated AADs
All server-side AES-256-GCM encryption uses 96-bit CSPRNG IVs formatted as `v1.gcm.<base64url(iv)>.<base64url(ciphertext_and_tag)>` via `SERVER_ENC_KEY` (32 bytes):

| Protected Artifact | Storage | Cipher / Hash | Domain-Separated AAD / Salt |
| :--- | :--- | :--- | :--- |
| `BW_Users` `data_json` | Google Sheet | `AES-256-GCM` | `hugo-bw:sheet:user:v1:<userId>` |
| `BW_Ciphers` `data_json` | Google Sheet | `AES-256-GCM` | `hugo-bw:sheet:cipher:v1:<cipherId>` |
| `BW_Folders` `data_json` | Google Sheet | `AES-256-GCM` | `hugo-bw:sheet:folder:v1:<folderId>` |
| Google OAuth Refresh Token | D1 (`kv_store`) | `AES-256-GCM` | `hugo-bw:oauth-rt:v1:<email>` |
| BYO Google OAuth Client Secret | D1 (`kv_store`) | `AES-256-GCM` | `hugo-bw:oauth-cs:v1:<email>` |
| Pre-auth OAuth State Client Secret | D1 (`kv_store`) | `AES-256-GCM` | `hugo-bw:oauth-state-cs:v1:<state>` |
| Cached Google Access Token | D1 (`kv_store`) | `AES-256-GCM` | `hugo-bw:google-at:v1:<email>` |
| Registration Fallback Code | D1 (`kv_store`) | `AES-256-GCM` | `hugo-bw:regcode:v1:<email>` |
| Account 2FA TOTP Secret | Google Sheet | `AES-256-GCM` | `hugo-bw:totp:v1:<userId>` |
| Client `masterPasswordHash` | Google Sheet | `PBKDF2-SHA256` (100k) | `hugo-bw:pw:v1:<salt>` |

### C. Registration Anti-Hijack, 2FA, Rate Limiting & Sheet Safety
- **5-Minute Registration Window (`REG_CODE_TTL_SEC = 300`):** Connecting a Sheet or clicking "Open Registration (5 min)" opens a 300s registration lock bound to the client's normalized network (`IPv4` exact or `IPv6 /64` prefix via `normalizeClientNetworkId`) plus an 8-character one-time fallback code stored encrypted in D1.
  - Same-network registrations pass seamlessly without entering the code.
  - Cross-network registrations must paste the 8-character code into Bitwarden's `Name` or `Master password hint` field. Verification hashes with `SHA-256` and compares in constant time, strips the code from `name`/`hint` before saving `BwUserRecord`, deletes the code on first use, and rate-limits failures (`5` attempts / `15` min).
  - Step-1 verified email JWT (`RegisterVerifyClaims`, `1800s` TTL) carries Step-1 `name` into `/register/finish`.
- **Hint Privacy:** Public `/api/accounts/password-hint` never leaks stored hints; authenticated users read their hint only via Google-authenticated `GET /portal/api/hint`.
- **2FA TOTP & Anti-Replay:** Supports RFC 6238 TOTP (`±1` step tolerance), records used counters in D1 (`bw:totp:used:<userId>:<counter>`), and provides recovery codes (`32` hex chars).
- **Session & Cookie Security:** Web Portal cookies are `HttpOnly; SameSite=Lax; Path=/` (plus `Secure` on HTTPS, `3600s` TTL); OAuth state TTL is `600s`; Bitwarden Access JWT (`HS256` via `JWT_SECRET`, `3600s` TTL) checks `securityStamp` and D1 device revocation (`30d` TTL).
- **Formula Injection & Operational Hygiene:** Google Sheets API v4 writes strictly enforce `valueInputOption=RAW`. Daily Cloudflare Cron (`0 3 * * *`) cleans expired D1 entries.

### D. Repository Secret Hygiene Rules
- Never commit `.dev.vars`, `wrangler.local.toml`, `*.pem`, Service Account JSON files, Cloudflare `account_id`, D1 `database_id`, `JWT_SECRET`, or `SERVER_ENC_KEY`.

---

## 3. Complete Source Code Map

### Primary Production Track (`apps/bitwarden-worker`)
- [`apps/bitwarden-worker/src/index.ts`](../../apps/bitwarden-worker/src/index.ts) — Cloudflare Worker entrypoint (`fetch` & `scheduled` cron cleanup).
- [`apps/bitwarden-worker/src/app.ts`](../../apps/bitwarden-worker/src/app.ts) — Bitwarden-compatible REST + Identity routes (`/api/config`, `/prelogin`, `/register/*`, `/connect/token`, `/api/sync`, `/api/ciphers*`, `/api/folders*`, `/api/two-factor*`, `/api/audit`), CORS, auth middleware, rate limiting.
- [`apps/bitwarden-worker/src/serializers.ts`](../../apps/bitwarden-worker/src/serializers.ts) — Bitwarden-compatible JSON serializers for profile, ciphers (`key`, `sshKey`), folders, and sync payloads.
- [`apps/bitwarden-worker/src/types.ts`](../../apps/bitwarden-worker/src/types.ts) — Worker env bindings, D1 KV interface, Bitwarden & Portal record interfaces.
- [`apps/bitwarden-worker/src/portal/routes.ts`](../../apps/bitwarden-worker/src/portal/routes.ts) — Web Portal auth, Google OAuth (`drive.file`, per-user BYO OAuth), Drive folder/sheet selection, registration code issuance, Google-protected hint endpoint.
- [`apps/bitwarden-worker/src/portal/ui.ts`](../../apps/bitwarden-worker/src/portal/ui.ts) — Bilingual (EN default / VI toggle) Portal HTML/CSS/JS UI.
- [`apps/bitwarden-worker/src/security/crypto.ts`](../../apps/bitwarden-worker/src/security/crypto.ts) — `PBKDF2-SHA256` (100k), `AES-256-GCM` at-rest helpers, `SERVER_ENC_KEY` decoding, SHA-256 helpers.
- [`apps/bitwarden-worker/src/security/jwt.ts`](../../apps/bitwarden-worker/src/security/jwt.ts) — HMAC-SHA256 JWT signing/verification for access tokens and email verification tokens.
- [`apps/bitwarden-worker/src/security/rate-limit.ts`](../../apps/bitwarden-worker/src/security/rate-limit.ts) — D1-backed sliding/window failure counters.
- [`apps/bitwarden-worker/src/storage/google-sheets.ts`](../../apps/bitwarden-worker/src/storage/google-sheets.ts) — Google Sheets v4 adapter (`BW_Users`, `BW_Ciphers`, `BW_Folders`, `BW_AuditLogs`), Layer-2 `AES-256-GCM` wrapping, `RAW` writes, descending row deletion.
- [`apps/bitwarden-worker/src/storage/google-drive.ts`](../../apps/bitwarden-worker/src/storage/google-drive.ts) — Google OAuth code exchange/refresh and Drive v3 folder/spreadsheet helpers.
- [`apps/bitwarden-worker/src/storage/d1-kv.ts`](../../apps/bitwarden-worker/src/storage/d1-kv.ts) — Cloudflare D1 `kv_store` adapter with TTL enforcement and pruning.
- [`apps/bitwarden-worker/src/storage/memory.ts`](../../apps/bitwarden-worker/src/storage/memory.ts) & [`interface.ts`](../../apps/bitwarden-worker/src/storage/interface.ts) — Storage abstraction and in-memory test adapter.
- [`apps/bitwarden-worker/migrations/0001_init.sql`](../../apps/bitwarden-worker/migrations/0001_init.sql) — D1 schema (`kv_store` + `idx_kv_expires_at`).
- [`apps/bitwarden-worker/tests/`](../../apps/bitwarden-worker/tests/) — Protocol, multi-user BYO isolation, and D1 KV Vitest suites.

### Shared Packages & Experimental Track
- [`packages/crypto-core/`](../../packages/crypto-core/) — Shared RFC 6238 TOTP, AES-256-GCM envelope, Argon2id/HKDF 2SKD primitives, domain matching, password generator, tests.
- [`packages/shared-types/`](../../packages/shared-types/) & [`packages/vault-client/`](../../packages/vault-client/) & [`apps/worker/`](../../apps/worker/) — Experimental 2SKD standalone client/worker track.

---

## 4. Known Design Trade-Offs & Audit Focus Checklist

When reviewing this codebase, pay special attention to:
1. **Layer-2 Recovery Dependency:** With `ENCRYPT_SHEET_AT_REST=true`, raw Google Sheet cells are unreadable without `SERVER_ENC_KEY`. Users must rely on Bitwarden's encrypted `.json` export for server-independent recovery (or operators must safeguard `SERVER_ENC_KEY`).
2. **D1 Compromise Blast Radius:** Cloudflare D1 holds AES-256-GCM encrypted Google OAuth refresh tokens (`SERVER_ENC_KEY`). If both D1 and `SERVER_ENC_KEY` were compromised, an attacker could read the Sheet (`v1.gcm.*` decrypted) **but still cannot decrypt vault passwords** because Layer-1 Bitwarden E2EE keys never touch the server.
3. **Cloudflare Workers PBKDF2 Iteration Cap (100,000):** Web Crypto on Cloudflare Workers limits `PBKDF2` to 100,000 iterations server-side; client-side KDF (`600,000+` PBKDF2 or Argon2id) already protects the pre-authentication hash in transit.
4. **Known Device Endpoint (`/api/devices/knowndevice`):** Currently returns `true` for Bitwarden Desktop 2026 login flow compatibility; evaluate whether email/device fingerprinting or stricter behavior is desired.
5. **Portal Cookie CSRF vs API CORS:** Portal mutating routes use `SameSite=Lax` cookies; audit whether explicit Origin/CSRF token verification should be added on `/portal/api/*` POST endpoints.
6. **Single-Account-Per-Sheet Design:** Each Google Sheet binds one Bitwarden account; audit `BW_Ciphers` batch scaling and Google Sheets API rate limits for large vaults.

---

## 5. Ready-to-Use Review Prompt for Another AI

Copy and paste the prompt below along with `hugo-pass-manager-audit.zip` (or the public GitHub repository `https://github.com/iDMA-dev/SheetWarden`):

```text
Please perform a thorough, adversarial security, cryptography, and architecture audit of Hugo Password Manager (SheetWarden).

Start by reading:
1. SECURITY.md and docs/en/SECURITY_SPEC.md
2. docs/en/AI_AUDIT_BRIEF.md
3. apps/bitwarden-worker/src/ (especially app.ts, portal/routes.ts, security/crypto.ts, security/jwt.ts, storage/google-sheets.ts, storage/d1-kv.ts)
4. packages/crypto-core/src/

Please evaluate and report:
1. Any cryptographic weaknesses, AAD misuse, IV reuse risks, timing side-channels, or Zero-Knowledge boundary leaks.
2. Authentication, session/cookie, CSRF, CORS, registration lock/anti-hijack, 2FA/TOTP anti-replay, or rate-limiting bypasses.
3. Google OAuth / Drive / Sheets API risks (token leakage, formula injection, partial failures, multi-user isolation flaws).
4. Bitwarden 2026 client protocol compatibility or reliability issues.
5. Prioritized findings (Critical / High / Medium / Low / Informational) with exact file paths, line numbers, attack scenarios, and concrete fixes.
```
