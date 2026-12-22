# AGENTS.md — Repository Rules for AI Assistants (SheetWarden / Hugo Pass Manager)

> **Start here on a new machine:** Read [`AI_HANDOFF.md`](./AI_HANDOFF.md) first for current status, new-machine setup, completed security fixes, and remaining production upgrade/acceptance steps.

## 1. Scope & Primary Docs
- **Production release scope:** `apps/bitwarden-worker` (deployed at `pass.idma.dev`, Cloudflare Worker + D1 + BYO Google Sheets / Service Account Google Sheets).
- **Experimental (out of production scope):** `apps/worker` (2SKD track), `packages/vault-client`, `packages/shared-types`. Keep their tests and typecheck green, do not treat `apps/worker` as production-ready.
- **Canonical docs to consult before changing security or migration behavior:**
  - [`AI_HANDOFF.md`](./AI_HANDOFF.md) — cross-machine continuation & production runbook
  - [`SECURITY.vi.md`](./SECURITY.vi.md) / [`SECURITY.md`](./SECURITY.md)
  - [`docs/vi/SECURITY_SPEC.md`](./docs/vi/SECURITY_SPEC.md) / [`docs/en/SECURITY_SPEC.md`](./docs/en/SECURITY_SPEC.md)
  - [`docs/vi/MIGRATION_GUIDE.md`](./docs/vi/MIGRATION_GUIDE.md) / [`docs/en/MIGRATION_GUIDE.md`](./docs/en/MIGRATION_GUIDE.md)
  - [`docs/vi/AI_AUDIT_BRIEF.md`](./docs/vi/AI_AUDIT_BRIEF.md) / [`docs/en/AI_AUDIT_BRIEF.md`](./docs/en/AI_AUDIT_BRIEF.md)

## 2. Mandatory Security Invariants (Do Not Regress)
1. **Fail-closed encryption at rest:** When `ENCRYPT_SHEET_AT_REST !== "false"` (production default), Google Sheets (`BW_Users`, `BW_Ciphers`, `BW_Folders`) and auth secrets/caches only accept valid `v2.gcm.<kid>.*` (or supported) envelopes with matching AAD, row ID, ownership, and runtime Zod schema. Never add plaintext `JSON.parse` fallbacks in runtime paths.
2. **HKDF key separation & versioning:** Keys are derived per purpose (`sheet`, `totp`, `oauth-rt`, `oauth-cs`, etc.) with `SERVER_ENC_KEY_ID` and optional `SERVER_ENC_KEY_PREVIOUS` for rotation.
3. **Serialized D1 locking & non-shifting deletes:** Concurrent mutations acquire ordered D1 write locks (`bw:lock:vault:<userId>` and `bw:lock:sheet:<spreadsheetId>`) with heartbeat renewal and pre-write lease fencing (`VaultWriteLockLostError`). Sheet deletes use in-place tombstones (`__DELETED__`) so row numbers never shift under concurrent edits.
4. **Decoupled vault revision state:** Sync/cipher/folder updates bump `bw:rev:*` instead of overwriting the full `BW_Users` row (prevents clobbering concurrent password/KDF/2FA/securityStamp updates).
5. **Session & refresh-token lifecycle:** Devices track `authGeneration`/`securityStamp` and token families. Password change, KDF change, 2FA recovery, or security reset invalidate old access & refresh tokens; refresh reuse revokes the token family; concurrent refresh allows at most one winner; 2FA disable/reset clears remembered-2FA tokens.
6. **Browser-bound OAuth, `googleSub` pinning & pending-sub lockdown:** OAuth flow binds state to a `__Host-hugo_oauth_bind` HttpOnly/Secure cookie + PKCE S256 + single-use atomic consumption + `email_verified === true` + pinned `PUBLIC_BASE_URL`. Legacy bindings missing `googleSub` lock down sensitive Portal routes (`403`) until `/portal/api/owner/verify` succeeds (allowlist: `/portal/api/me`, `/portal/api/owner/kdf`, `/portal/api/owner/verify`, `/portal/api/logout`). Reconnect only replaces the active binding after confirming **write** access to the active Sheet.
7. **OAuth credential resolution:** Always resolve `binding`'s OAuth credentials via `resolveUserOAuthCredentials(env, binding, keyring)` (never swap in `session`'s BYO client when `binding.oauthClientId` is undefined). Use `readActiveSheetUserWithFallback` for `owner/kdf`, `owner/verify`, and `hint`.
8. **Idempotent chunked import:** `/api/ciphers/import` enforces body/count limits, chunks writes (`IMPORT_CHUNK_SIZE = 250`), uses deterministic UUIDs, propagates HTTP `429` + `Retry-After`, and restores soft-deleted ciphers (`cipher.deletedDate = null`).
9. **Browser-side KDF derivation & strict CSP:** Portal derives Argon2id and PBKDF2 `masterPasswordHash` client-side via `src/portal/kdf-browser.ts` (bundled into `src/portal/kdf-bundle.ts`, served at `GET /portal/assets/kdf.js`). Keep Portal CSP free of `unsafe-inline`.
10. **Registration code UX:** The 8-character registration code goes strictly in the Bitwarden **`Name`** field — **never** ask users to put it in `masterPasswordHint` (that remains the user's personal password hint).
11. **Exhaustive maintenance write freeze:** `MAINTENANCE_READ_ONLY=true` must block all mutations (including `/api/accounts/register`, `GET /portal/auth/google`, and `GET /portal/auth/google/callback`) with `503` + `Retry-After` while allowing login and sync.
12. **Atomic anti-automation:** Rate limits, TOTP replay protection, and registration code single-use consumption must stay atomic in D1.

## 3. Required Rebuild & Verification Commands
- If you edit `apps/bitwarden-worker/src/portal/kdf-browser.ts`:
  ```bash
  npm run build:portal-kdf -w @hugo-pass/bitwarden-worker
  ```
- If you edit `apps/bitwarden-worker/src/cli/migrate-sheet.ts` or `apps/bitwarden-worker/src/storage/migration.ts`:
  ```bash
  npm run build:cli -w @hugo-pass/bitwarden-worker
  ```
- Before committing or claiming completion, run:
  ```bash
  npm run typecheck
  npm test
  npm run build:portal-kdf -w @hugo-pass/bitwarden-worker && git diff --exit-code apps/bitwarden-worker/src/portal/kdf-bundle.ts
  npm run dry-run
  node apps/bitwarden-worker/scripts/migrate-sheet-encryption.mjs --help
  ```

## 4. Secret & Git Hygiene (Strict)
- **NEVER** commit, print, or paste real secrets, tokens, or local config files: `.dev.vars`, `wrangler.local.toml`, `*.pem`, `service-account*.json`, `GOCSPX-*`, or private keys.
- Keep `wrangler.toml` with placeholder IDs only; production `account_id` and D1 `database_id` live exclusively in gitignored `apps/bitwarden-worker/wrangler.local.toml`.
- Keep changes minimal and preserve Bitwarden client compatibility.
