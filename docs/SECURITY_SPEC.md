# Hugo Pass Manager — Security & Cryptography Specification

## 1. Threat Model & Core Guarantees
- **Google Sheet compromise (read or write):** Attackers who obtain read access to the Google Sheet see only random IDs, numeric timestamps, and authenticated `AES-256-GCM` ciphertexts. Neither `Master Password`, `Secret Key`, `Vault Key`, website titles, URLs, usernames, passwords, nor item 2FA secrets ever leave the client in plaintext. Attackers who tamper with cells, swap ciphertexts between rows, or roll back row versions fail GCM tag / AAD verification immediately.
- **Cloudflare Worker compromise (passive):** The Worker never receives `Master Password`, `Secret Key`, `Master Encryption Key (MEK)`, or `Vault Key`. It only verifies `clientAuthProof` (re-hashed server-side with `PBKDF2-SHA256` 100,000 iterations + per-vault random `serverSalt`) and stores an AES-GCM encrypted copy of the login 2FA TOTP secret (`SERVER_ENC_KEY`).
- **Brute-force / Credential stuffing:** Even if `encryptedVaultKey` and `kdfSalt` are leaked, an attacker must brute-force both a user's `Master Password` (through Argon2id 64 MiB) and the 145-bit `Secret Key` (`HP1-...`). Online guesses are blocked by Cloudflare KV rate limiting (5 failures / 15 min window).

---

## 2. Two-Secret Key Derivation (2SKD)

Inputs on client:
- `masterPassword` (NFKC-normalized)
- `secretKey` (`HP1-XXXXXX-XXXXXX-XXXXXX-XXXXXX-XXXXXX`, normalized uppercase)
- `email` (trimmed lowercase)
- `kdfSalt` (32 random CSPRNG bytes)
- `kdfParams` (`alg: "argon2id"`, `m: 65536`, `t: 3`, `p: 1`)

Derivation steps (`packages/crypto-core/src/kdf.ts`):
1. `saltInput = HKDF-SHA256(ikm = utf8(email), salt = kdfSalt, info = "hugo-pass:kdf-salt:v1", len = 32)`
2. `argonOut = Argon2id(password = utf8(masterPassword), salt = saltInput, m, t, p, dkLen = 32)`
3. `skKey = HKDF-SHA256(ikm = utf8(secretKey), salt = kdfSalt, info = "hugo-pass:secret-key:v1", len = 32)`
4. `masterKey = HKDF-SHA256(ikm = argonOut || skKey, salt = kdfSalt, info = "hugo-pass:master-key:v1", len = 32)`
5. `masterEncryptionKey = HKDF-SHA256(ikm = masterKey, salt = kdfSalt, info = "hugo-pass:mek:v1", len = 32)` *(stays in client RAM only)*
6. `authKey = HKDF-SHA256(ikm = masterKey, salt = kdfSalt, info = "hugo-pass:auth:v1", len = 32)`
7. `clientAuthProof = base64url(SHA256("hugo-pass:auth-proof:v1:" || authKey))` *(sent to Worker)*

Intermediate buffers are zeroized via `wipeBytes()` before returning.

---

## 3. Envelope Encryption & AAD Binding

- **Cipher:** `AES-256-GCM` with fresh 96-bit CSPRNG IV per encryption and 128-bit authentication tag.
- **Format:** `v1.gcm.<base64url(iv)>.<base64url(ciphertext_and_tag)>`
- **Vault Key Wrapping:**
  - `VaultKey` (256-bit random) is wrapped by `masterEncryptionKey` with AAD:
    `hugo-pass:vault-key:v1:<vaultId>`
  - Rotating the Master Password or Secret Key only re-wraps `VaultKey`; existing vault items remain untouched.
- **Item Encryption:**
  - Full JSON payload (`type`, `title`, `username`, `password`, `urls`, `totp`, `notes`, etc.) is encrypted with `VaultKey` using AAD:
    `hugo-pass:item:v1:<vaultId>:<itemId>:<version>`
  - Binding `vaultId`, `itemId`, and `version` in AAD defeats cross-vault substitution, row-swapping, and version-rollback attacks.

---

## 4. Two-Layer 2FA & Session Security

1. **Vault Login 2FA (Cloudflare Worker):**
   - `POST /api/v1/auth/login` verifies `clientAuthProof` and issues a single-use 3-minute `mfaChallengeToken` (`typ: "mfa"`).
   - `POST /api/v1/auth/verify-2fa` validates either:
     - **TOTP (RFC 6238):** `±1` step window; `totp:used:<vaultId>:<matchedCounter>` is recorded in KV (TTL 120s) to block TOTP replay within the same 30s window.
     - **Recovery Codes:** 10 one-time codes (`XXXX-XXXX-XXXX`), salted SHA-256 hashed (`hugo-pass:recovery:v1:<vaultId>:<code>`), removed upon use.
2. **Rotating Refresh Tokens & Remote Revocation:**
   - Access JWT (`typ: "access"`, 15 min) is validated against `device:<deviceId>` in KV on every authenticated request, making remote revocation (`DELETE /api/v1/auth/devices/:deviceId`) immediate.
   - `POST /api/v1/auth/refresh` rotates the refresh token and retains `previousRefreshTokenHash`. Reuse of a rotated refresh token immediately revokes the entire device session and writes a `TOKEN_REFRESH_REUSE_DETECTED` `ALERT` audit entry.
3. **Built-in Vault Authenticator:**
   - Stored inside the encrypted item payload (`payload.totp`), computed locally in `crypto-core` (`SHA1` / `SHA256` / `SHA512`, 6 or 8 digits).

---

## 5. Google Sheets Schema (Zero-Plaintext)

All Google Sheets writes use `valueInputOption=RAW` to prevent formula injection.

- **`VaultMeta` tab:** `key | value | updated_at` (`vault_meta`, `auth_record`)
- **`VaultItems` tab:** `item_id | version | updated_at | deleted | ciphertext`
- **`AuditLogs` tab:** `timestamp | event | device_id | device_name | ip_hash | status | detail`
