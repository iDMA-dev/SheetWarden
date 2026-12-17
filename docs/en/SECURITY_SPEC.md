🌐 **English** | [Tiếng Việt](../vi/SECURITY_SPEC.md) · [← Back to README](../../README.md)

# Hugo Password Manager — Security & Cryptography Specification

This specification covers **both** tracks in this repository:
1. **Primary Production Track (`apps/bitwarden-worker`)**: Bitwarden-compatible Zero-Knowledge server on Cloudflare Workers + Cloudflare D1 + BYO Google Sheets.
2. **Experimental Custom Client Track (`packages/crypto-core`, `packages/vault-client`, `apps/worker`)**: Standalone Two-Secret Key Derivation (2SKD) custom vault protocol.

---

## Part A: Bitwarden-Compatible BYO Google Sheets Server (`apps/bitwarden-worker`)

### 1. Client-Side Zero-Knowledge Encryption
- Official Bitwarden clients (browser extensions, desktop, mobile, CLI) perform all key derivation (`PBKDF2-SHA256` 600,000+ iterations or `Argon2id`) and authenticated symmetric encryption locally before calling `/api/ciphers`, `/api/folders`, or `/api/sync`.
- Plaintext Master Passwords, `VaultKey`s, login titles, URLs, usernames, passwords, TOTP item seeds, and secure notes never leave the user's device.

### 2. Server Authentication & Storage Cryptography
- **Master Password Hash Verification:** The client sends only an authentication hash (`masterPasswordHash`), never the Master Password or Encryption Key. The server re-stretches it with `PBKDF2-SHA256` (100,000 iterations, salt domain `hugo-bw:pw:v1:<salt>`) + per-user random salt and verifies using constant-time comparison.
- **Layer-2 At-Rest Wrapping (`ENCRYPT_SHEET_AT_REST=true`):** Before writing user records, ciphers, or folders to the user's Google Sheet (`BW_Users`, `BW_Ciphers`, `BW_Folders`), server-stored rows are additionally wrapped with `AES-256-GCM` (`SERVER_ENC_KEY`) as `v1.gcm.<iv>.<ciphertext_and_tag>` bound to the row UUID via AAD.
- **Formula Injection Protection:** Every Google Sheets API v4 append/update uses `valueInputOption=RAW`.

#### Domain-Separated AAD & At-Rest Wrapping Table (`apps/bitwarden-worker`)

| Protected Artifact | Storage Location | Cipher / Hash | Domain-Separated AAD / Salt |
| :--- | :--- | :--- | :--- |
| `BW_Users` `data_json` cell | Google Sheet (`BW_Users`) | `AES-256-GCM` (`SERVER_ENC_KEY`) | `hugo-bw:sheet:user:v1:<userId>` |
| `BW_Ciphers` `data_json` cell | Google Sheet (`BW_Ciphers`) | `AES-256-GCM` (`SERVER_ENC_KEY`) | `hugo-bw:sheet:cipher:v1:<cipherId>` |
| `BW_Folders` `data_json` cell | Google Sheet (`BW_Folders`) | `AES-256-GCM` (`SERVER_ENC_KEY`) | `hugo-bw:sheet:folder:v1:<folderId>` |
| Google OAuth refresh token | Cloudflare D1 (`kv_store`) | `AES-256-GCM` (`SERVER_ENC_KEY`) | `hugo-bw:oauth-rt:v1:<email>` |
| BYO Google OAuth Client Secret | Cloudflare D1 (`kv_store`) | `AES-256-GCM` (`SERVER_ENC_KEY`) | `hugo-bw:oauth-cs:v1:<email>` |
| Pre-auth OAuth state Client Secret | Cloudflare D1 (`kv_store`) | `AES-256-GCM` (`SERVER_ENC_KEY`) | `hugo-bw:oauth-state-cs:v1:<state>` |
| Cached Google access token | Cloudflare D1 (`kv_store`) | `AES-256-GCM` (`SERVER_ENC_KEY`) | `hugo-bw:google-at:v1:<email>` |
| Registration fallback code | Cloudflare D1 (`kv_store`) | `AES-256-GCM` (`SERVER_ENC_KEY`) | `hugo-bw:regcode:v1:<email>` |
| Account 2FA TOTP secret | Google Sheet (`BW_Users`) | `AES-256-GCM` (`SERVER_ENC_KEY`) | `hugo-bw:totp:v1:<userId>` |
| Client `masterPasswordHash` | Google Sheet (`BW_Users`) | `PBKDF2-SHA256` (100,000 iters) | `hugo-bw:pw:v1:<salt>` |

### 3. Registration Anti-Hijack, Session TTLs, Bitwarden 2026 Compatibility & 2FA
- **5-Minute Registration Window & Anti-Hijack (`REG_CODE_TTL_SEC = 300`):**
  - Connecting or opening registration on the Web Portal issues a 5-minute window bound to the normalized client network (`IPv4` exact or `IPv6 /64` prefix via `normalizeClientNetworkId`) plus an 8-character one-time fallback code encrypted in D1 (`hugo-bw:regcode:v1:<email>`).
  - Same-network registrations pass without requiring manual code entry; cross-network registrations must supply the 8-character code in Bitwarden's `Name` or `Master password hint` field (checked via `SHA-256` + `constantTimeEqualStrings`, stripped before saving `BwUserRecord`, deleted after single use, and rate-limited at 5 failures / 15 minutes).
  - Two-step registration issues a 30-minute signed `RegisterVerifyClaims` JWT (`1800s`) that preserves Step-1 `name` into `/register/finish`.
- **Hint Privacy:** Public unauthenticated password-hint endpoints never disclose the user's hint; viewing a stored hint requires an authenticated Google Portal session via `GET /portal/api/hint`.
- **Session, Cookie & Token TTLs:**
  - Web Portal session cookie: `HttpOnly`, `SameSite=Lax`, `Secure` (HTTPS), `3600s` (1 hour) TTL.
  - OAuth pre-auth state: `600s` (10 minutes) TTL.
  - Bitwarden Access JWT (`HS256` signed with `JWT_SECRET`): `3600s` (1 hour) TTL, checked against `securityStamp` and D1 device record (`30 days` / `2,592,000s` TTL).
- **Bitwarden 2026 Protocol Compatibility:** `/identity/accounts/prelogin` and `/identity/accounts/prelogin/password` return both flat KDF fields and `kdfSettings: { kdfType, iterations, memory, parallelism }` + `salt: null` (defaulting unknown emails to PBKDF2 `0` / `600000` to avoid account enumeration). Registration persists `accountKeys` (`publicKey`, `privateKey`, `signedPublicKey`, `signatureKeyPair`, `securityState`) and cipher sync preserves per-cipher `key` and `sshKey`.
- **Account TOTP Secrets & Anti-Replay:** Encrypted with `AES-256-GCM` (`hugo-bw:totp:v1:<userId>`); verified time-step counters (`±1` step tolerance) are written to D1 (`bw:totp:used:<userId>:<counter>`) with TTL cleanup to block replay within the same 30-second window.
- **Rate Limiting & Scheduled Cleanup:** Login, registration code verification, and 2FA endpoints track IP + email failures in D1 (5 failed attempts per 15-minute window). Cloudflare Cron (`0 3 * * *`) prunes expired D1 records daily.

---

## Part B: Experimental 2SKD Protocol (`packages/crypto-core` & `apps/worker`)

### 1. Threat Model & Core Guarantees
- **Google Sheet compromise (read or write):** Attackers with read access see only random IDs, numeric timestamps, and authenticated `AES-256-GCM` ciphertexts. Attackers who tamper with cells, swap ciphertexts between rows, or roll back row versions fail GCM tag / AAD verification immediately.
- **Cloudflare Worker compromise (passive):** The Worker never receives `Master Password`, `Secret Key`, `Master Encryption Key (MEK)`, or `Vault Key`. It only verifies `clientAuthProof` (re-hashed server-side with `PBKDF2-SHA256` 100,000 iterations + per-vault random `serverSalt`).
- **Brute-force / Credential stuffing:** Attacker must brute-force both `Master Password` (Argon2id 64 MiB) and the 145-bit `Secret Key` (`HP1-...`). Online guesses are blocked by Cloudflare KV rate limiting (5 failures / 15 min window).

### 2. Two-Secret Key Derivation (2SKD)
Inputs on client (`packages/crypto-core/src/kdf.ts`):
- `masterPassword` (NFKC-normalized)
- `secretKey` (`HP1-XXXXXX-XXXXXX-XXXXXX-XXXXXX-XXXXXX`, normalized uppercase)
- `email` (trimmed lowercase)
- `kdfSalt` (32 random CSPRNG bytes)
- `kdfParams` (`alg: "argon2id"`, `m: 65536`, `t: 3`, `p: 1`)

Derivation steps:
1. `saltInput = HKDF-SHA256(ikm = utf8(email), salt = kdfSalt, info = "hugo-pass:kdf-salt:v1", len = 32)`
2. `argonOut = Argon2id(password = utf8(masterPassword), salt = saltInput, m, t, p, dkLen = 32)`
3. `skKey = HKDF-SHA256(ikm = utf8(secretKey), salt = kdfSalt, info = "hugo-pass:secret-key:v1", len = 32)`
4. `masterKey = HKDF-SHA256(ikm = argonOut || skKey, salt = kdfSalt, info = "hugo-pass:master-key:v1", len = 32)`
5. `masterEncryptionKey = HKDF-SHA256(ikm = masterKey, salt = kdfSalt, info = "hugo-pass:mek:v1", len = 32)` *(client RAM only)*
6. `authKey = HKDF-SHA256(ikm = masterKey, salt = kdfSalt, info = "hugo-pass:auth:v1", len = 32)`
7. `clientAuthProof = base64url(SHA256("hugo-pass:auth-proof:v1:" || authKey))` *(sent to Worker)*

Intermediate buffers are zeroized via `wipeBytes()` before returning.

### 3. Envelope Encryption & AAD Binding
- **Cipher:** `AES-256-GCM` with fresh 96-bit CSPRNG IV per encryption and 128-bit authentication tag (`v1.gcm.<base64url(iv)>.<base64url(ciphertext_and_tag)>`).
- **Vault Key Wrapping:** `VaultKey` (256-bit random) wrapped by `masterEncryptionKey` with AAD `hugo-pass:vault-key:v1:<vaultId>`.
- **Item Encryption:** Full JSON payload encrypted with `VaultKey` using AAD `hugo-pass:item:v1:<vaultId>:<itemId>:<version>`, preventing cross-vault substitution, row-swapping, and version-rollback attacks.
