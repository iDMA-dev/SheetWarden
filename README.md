# SheetWarden

**SheetWarden** is an open-source, **Zero-Knowledge, Bitwarden-compatible** password vault backend that runs serverlessly on **Cloudflare Workers + Cloudflare D1** and stores each user's encrypted vault inside **their own Google Sheet** (Bring-Your-Own Google Drive Storage).

Connect official open-source Bitwarden clients (**Chrome / Edge / Brave / Firefox extensions, Windows / macOS / Linux desktop apps, iOS / Android mobile apps, and CLI**) with zero custom client builds required.

> **Trademark Notice:** SheetWarden is an independent open-source project and is not affiliated with, endorsed by, or sponsored by Bitwarden, Inc.

---

## Why SheetWarden? (Trust & Zero-Knowledge Guarantees)

Users can audit every line of code running on this server:

1. **Client-Side Zero-Knowledge Encryption:** Official Bitwarden clients encrypt your vault key, titles, URLs, usernames, passwords, notes, and TOTP secrets **on your device** before anything leaves your browser or phone. Neither the Cloudflare Worker operator nor Google can read your passwords.
2. **Your Data Lives in Your Own Google Drive:** Each user signs in on the Web Portal (`/`), chooses or creates a folder and Google Sheet in **their own Google Drive**, and can revoke access at any time (`POST /portal/api/disconnect`).
3. **Minimal OAuth Scope (`drive.file`):** SheetWarden only requests `openid email https://www.googleapis.com/auth/drive.file` — it cannot list, read, or modify unrelated files in your Google Drive.
4. **Optional Layer-2 At-Rest Wrapping (`ENCRYPT_SHEET_AT_REST`):** Sheet cells (`BW_Users`, `BW_Ciphers`, `BW_Folders`) can additionally be wrapped with `AES-256-GCM` before hitting Google Sheets.
5. **No Secrets in Source Control:** All deployment keys (`JWT_SECRET`, `SERVER_ENC_KEY`, `GOOGLE_OAUTH_CLIENT_SECRET`), Cloudflare `account_id`, and D1 `database_id` live strictly in Cloudflare Secrets and gitignored `wrangler.local.toml`.

---

## Architecture

```text
┌──────────────────────────────────────────────────────────┐
│  Official Bitwarden Clients (Zero-Knowledge Encryption)  │
│  Chrome / Edge / Firefox • Win / macOS • iOS / Android   │
└────────────────────────────┬─────────────────────────────┘
                             │ Bitwarden REST / Identity API
                             ▼
┌──────────────────────────────────────────────────────────┐
│           SheetWarden (Cloudflare Worker + Hono)         │
│  - Web Portal (/) for Google OAuth + Folder/Sheet Picker │
│  - PBKDF2-SHA256 (100k) auth verification + JWT + 2FA    │
│  - KV/D1 Rate Limiting, TOTP Anti-Replay & Audit Logs    │
├────────────────────────────┬─────────────────────────────┤
│  Cloudflare D1 (`BW_DB`)   │  Google Drive & Sheets API  │
│  - User -> Sheet bindings  │  - Per-user Google Sheet    │
│  - Device sessions & TTL   │  - BW_Users / BW_Ciphers /  │
│  - Rate limit & 2FA replay │    BW_Folders / BW_AuditLogs│
└────────────────────────────┴─────────────────────────────┘
```

---

## Quick Start (Self-Hosting on Cloudflare Free Tier)

> Runs within Cloudflare Workers & D1 Free Tier (**100,000 D1 writes/day**, **5,000,000 D1 reads/day**, **5 GB**).

1. **Install dependencies & verify tests:**
   ```bash
   npm install
   npm test
   ```
2. **Create a Google OAuth 2.0 Web Client:**
   - Enable **Google Drive API** and **Google Sheets API** in Google Cloud Console.
   - Add `https://<your-worker>.workers.dev/portal/auth/google/callback` as an Authorized Redirect URI.
   - Request scopes: `openid`, `email`, `https://www.googleapis.com/auth/drive.file`.
3. **Create your local gitignored Wrangler config:**
   ```bash
   cd apps/bitwarden-worker
   cp wrangler.toml wrangler.local.toml
   npx wrangler login
   npx wrangler d1 create sheetwarden-db
   # Paste the returned database_id (and optionally your account_id) into wrangler.local.toml
   npx wrangler d1 migrations apply sheetwarden-db --remote --config wrangler.local.toml
   ```
4. **Set Cloudflare Secrets:**
   ```bash
   openssl rand -base64 48   # -> JWT_SECRET
   openssl rand -base64 32   # -> SERVER_ENC_KEY

   npx wrangler secret put JWT_SECRET --config wrangler.local.toml
   npx wrangler secret put SERVER_ENC_KEY --config wrangler.local.toml
   npx wrangler secret put GOOGLE_OAUTH_CLIENT_ID --config wrangler.local.toml
   npx wrangler secret put GOOGLE_OAUTH_CLIENT_SECRET --config wrangler.local.toml
   ```
5. **Deploy:**
   ```bash
   npx wrangler deploy --config wrangler.local.toml
   ```

Detailed Vietnamese guides are available in:
- [docs/SETUP_GOOGLE_SHEETS.md](./docs/SETUP_GOOGLE_SHEETS.md)
- [docs/CONNECT_BITWARDEN_CLIENTS.md](./docs/CONNECT_BITWARDEN_CLIENTS.md)
- [docs/SECURITY_SPEC.md](./docs/SECURITY_SPEC.md)

---

## Monorepo Structure

| Package / App | Purpose |
| :--- | :--- |
| `apps/bitwarden-worker` | **SheetWarden** — Bitwarden-compatible Cloudflare Worker + D1 + BYO Google Sheets Web Portal |
| `packages/crypto-core` | Shared pure-TS Web Crypto / `@noble/hashes` primitives (RFC 6238 TOTP, AES-256-GCM, Argon2id, HKDF) |
| `packages/shared-types` | Shared Zod schemas & TypeScript contracts |
| `packages/vault-client` | Custom Zero-Knowledge client SDK (from experimental custom client track) |
| `apps/worker` | Standalone custom-protocol Cloudflare Worker API (experimental track) |

---

## Enabling 2FA (TOTP)

After creating your account in a Bitwarden client, enable account-level 2FA via the bundled CLI helper:

```bash
npm run setup-2fa -w @hugo-pass/bitwarden-worker
```

---

## Contributing

Contributions, security reviews, and pull requests are welcome!
Please run `npm run typecheck`, `npm test`, and `npm run dry-run` before opening a PR, and never commit `.dev.vars`, `wrangler.local.toml`, or any personal account IDs/tokens.

## License

[MIT](./LICENSE)
