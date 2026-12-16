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
- **Master Password Hash Verification:** The client sends only an authentication hash (`masterPasswordHash`), never the Master Password or Encryption Key. The server re-stretches it with `PBKDF2-SHA256` (100,000 iterations) + per-user random salt and verifies using constant-time comparison.
- **Layer-2 At-Rest Wrapping (`ENCRYPT_SHEET_AT_REST=true`):** Before writing user records, ciphers, or folders to the user's Google Sheet (`BW_Users`, `BW_Ciphers`, `BW_Folders`), server-stored rows can additionally be wrapped with `AES-256-GCM` (`SERVER_ENC_KEY`) so raw Sheet exports remain doubly opaque.
- **Google OAuth Refresh Tokens:** Encrypted at rest in Cloudflare D1 using `AES-256-GCM` (`SERVER_ENC_KEY`) with domain-separated AAD (`hugo-bw:oauth-rt:v1:<email>`), ensuring a stolen D1 row cannot be transplanted across users.
- **Formula Injection Protection:** Every Google Sheets API v4 append/update uses `valueInputOption=RAW`.

### 3. Account 2FA, Anti-Replay & Rate Limiting
- **Account TOTP Secrets:** Encrypted with `AES-256-GCM` and AAD `hugo-bw:totp:v1:<userId>`.
- **TOTP Anti-Replay:** Verified time-step counters (`±1` step tolerance) are written to D1 (`bw:totp:used:<userId>:<counter>`) with TTL cleanup so a captured 6-digit code cannot be replayed within the same 30-second window.
- **Rate Limiting:** Login and 2FA endpoints track IP + email failure counters in D1 (blocking after 5 failed attempts per 15-minute window).
- **Scheduled Cleanup:** A Cloudflare Cron trigger (`0 3 * * *`) prunes expired D1 sessions and temporary challenge records daily.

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
