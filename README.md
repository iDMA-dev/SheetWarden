🌐 **English** | [Tiếng Việt](./README.vi.md)

# Hugo Password Manager

**Hugo Password Manager** is an open-source, **Zero-Knowledge, Bitwarden-compatible** password vault backend that runs serverlessly on **Cloudflare Workers + Cloudflare D1** and stores each user's encrypted vault inside **their own Google Sheet** (Bring-Your-Own Google Drive Storage).

Connect official open-source Bitwarden clients (**Chrome / Edge / Brave / Firefox extensions, Windows / macOS / Linux desktop apps, iOS / Android mobile apps, and CLI**) with zero custom client builds required.

### Download Official Open-Source Bitwarden Clients

| Platform | Official Open-Source Download Link |
| :--- | :--- |
| **All Platforms Overview** | [bitwarden.com/download](https://bitwarden.com/download/) |
| **Chrome / Edge / Brave / Arc** | [Chrome Web Store](https://chromewebstore.google.com/detail/bitwarden-password-manage/nngceckbapebfimnlniiiahkandclblb) |
| **Firefox** | [Firefox Add-ons](https://addons.mozilla.org/firefox/addon/bitwarden-password-manager/) |
| **Desktop (Windows / macOS / Linux)** | [GitHub Releases (`bitwarden/clients`)](https://github.com/bitwarden/clients/releases) |
| **iOS (iPhone / iPad)** | [Apple App Store](https://apps.apple.com/app/bitwarden-password-manager/id1137397744) |
| **Android (Google Play / Open-Source F-Droid)** | [Google Play](https://play.google.com/store/apps/details?id=com.x8bit.bitwarden) · [F-Droid Repo](https://mobileapp.bitwarden.com/fdroid/) |
| **Bitwarden Client Source Code** | [github.com/bitwarden/clients](https://github.com/bitwarden/clients) |

> **First-Time Signup Protection:** After connecting your Google Sheet on the Web Portal (`/`), the Portal displays an **8-character One-Time Registration Code** (valid for 15 minutes). Paste that code into Bitwarden's **Master password hint** field when creating your account for the first time — once verified, the code is burned and cleared automatically, and additional devices just sign in normally.

> **Trademark Notice:** Hugo Password Manager is an independent open-source project and is not affiliated with, endorsed by, or sponsored by Bitwarden, Inc.

> **Non-Technical Users (Zero Coding Required):** Want an AI assistant (Google Antigravity, Cursor, Claude Code, Windsurf, or GitHub Copilot) to install and configure everything for you automatically? Follow the **[AI-Assisted Setup Guide](./docs/en/AI_SETUP_GUIDE.md)**.

---

## Shared Server vs. Self-Hosted Worker (Which Should You Use?)

Because each user's vault lives in **their own Google Sheet** and payloads are encrypted locally before upload, Hugo Password Manager supports **both** deployment models cleanly:

| Model | How It Works | Free Tier Capacity & Privacy | Best For |
| :--- | :--- | :--- | :--- |
| **1. Public / Shared Cloudflare Worker** | Use our public hosted instance ([`https://pass.idma.dev`](https://pass.idma.dev), Cloudflare `workers.dev` backup [`https://sheetwarden.gafaba.workers.dev`](https://sheetwarden.gafaba.workers.dev)) or share one Worker URL across teams. With **Per-User BYO Google OAuth**, each user enters their own Google Cloud Client ID & Secret (`drive.file`) and saves their vault on **their own Google Drive**. | Runs inside Cloudflare's Free Tier (**5,000,000 D1 reads/day**, **100,000 D1 writes/day**, **100,000 Worker requests/day**). **Unlimited public users** (no 100-user OAuth cap and zero need to trust a shared Google OAuth screen). Zero-Knowledge encryption means **even the server owner cannot read anyone's passwords**. | Public users, teams, or families who want zero server setup while keeping their own Google Cloud credentials. |
| **2. Self-Hosted Personal Worker** | Each user deploys their own independent Worker + D1 database onto **their own free Cloudflare account** and uses their own Google Cloud OAuth credentials. | **100% independent** infrastructure, full source control, zero reliance on third-party uptime. Free via Cloudflare Workers + D1 Free Tier. | Developers, privacy enthusiasts, or organizations wanting full infrastructure sovereignty. |

---

## Why Hugo Password Manager? (Trust & Zero-Knowledge Guarantees)

Users can audit every line of code running on this server:

1. **Client-Side Zero-Knowledge Encryption:** Official Bitwarden clients encrypt your vault key, titles, URLs, usernames, passwords, notes, and TOTP secrets **on your device** before anything leaves your browser or phone. Neither the Cloudflare Worker operator nor Google can read your passwords.
2. **Your Data Lives in Your Own Google Drive:** Each user signs in on the Web Portal (`/`), chooses or creates a folder and Google Sheet in **their own Google Drive**, and can revoke access at any time (`POST /portal/api/disconnect`).
3. **Minimal OAuth Scope (`drive.file`) & BYO OAuth Credentials:** Hugo Password Manager only requests `openid email https://www.googleapis.com/auth/drive.file` — it cannot list, read, or modify unrelated files in your Google Drive. Users can bring **their own Google Cloud OAuth Client ID & Secret** directly on the Web Portal (encrypted at rest via `AES-256-GCM`), so you never even have to trust another operator's Google OAuth consent screen.
4. **Optional Layer-2 At-Rest Wrapping (`ENCRYPT_SHEET_AT_REST`) & Backup Domain (`BACKUP_SERVER_URL`):** Sheet cells (`BW_Users`, `BW_Ciphers`, `BW_Folders`) can additionally be wrapped with `AES-256-GCM` before hitting Google Sheets, and operators can expose a `BACKUP_SERVER_URL` using Cloudflare's built-in `*.workers.dev` domain (for example `https://sheetwarden.gafaba.workers.dev`, independent of custom domain `idma.dev`, alongside `https://pass.idma.dev`) backed by the same D1 binding and Google Sheet.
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
│       Hugo Password Manager (Cloudflare Worker + Hono)   │
│  - Web Portal (/) for Google OAuth + Folder/Sheet Picker │
│  - PBKDF2-SHA256 (100k) auth verification + JWT + 2FA    │
│  - D1/KV Rate Limiting, TOTP Anti-Replay & Audit Logs    │
├────────────────────────────┬─────────────────────────────┤
│  Cloudflare D1 (`BW_DB`)   │  Google Drive & Sheets API  │
│  - User -> Sheet bindings  │  - Per-user Google Sheet    │
│  - Device sessions & TTL   │  - BW_Users / BW_Ciphers /  │
│  - Rate limit & 2FA replay │    BW_Folders / BW_AuditLogs│
└────────────────────────────┴─────────────────────────────┘
```

---

## Quick Start (Self-Hosting on Cloudflare Free Tier)

> Technical identifiers `sheetwarden` (Worker name) and `sheetwarden-db` (D1 database name) are kept as defaults to match `apps/bitwarden-worker/wrangler.toml`.

1. **Install dependencies & verify tests:**
   ```bash
   npm install
   npm test
   ```
2. **Create a Google OAuth 2.0 Web Client (either server-wide or per-user in the Web Portal):**
   - Enable **Google Drive API** and **Google Sheets API** in Google Cloud Console.
   - Add `https://<your-worker>/portal/auth/google/callback` (and your backup domain's callback if configuring `BACKUP_SERVER_URL`) as an Authorized Redirect URI.
   - Configure scopes: `openid`, `email`, `https://www.googleapis.com/auth/drive.file`.
   - For **Per-User BYO OAuth mode**, you can leave `GOOGLE_OAUTH_CLIENT_ID` and `GOOGLE_OAUTH_CLIENT_SECRET` unset on the server — every user will enter their own OAuth credentials safely on `/`.
3. **Create your local gitignored Wrangler config & D1 database:**
   ```bash
   cd apps/bitwarden-worker
   cp wrangler.toml wrangler.local.toml
   npx wrangler login
   npx wrangler d1 create sheetwarden-db
   # Paste the returned database_id (and account_id if prompted) into wrangler.local.toml
   npx wrangler d1 migrations apply sheetwarden-db --remote --config wrangler.local.toml
   ```
4. **Set Cloudflare Secrets:**
   ```bash
   openssl rand -base64 48   # -> JWT_SECRET
   openssl rand -base64 32   # -> SERVER_ENC_KEY

   npx wrangler secret put JWT_SECRET --config wrangler.local.toml
   npx wrangler secret put SERVER_ENC_KEY --config wrangler.local.toml
   # Optional if using Per-User BYO OAuth in the Web Portal:
   # npx wrangler secret put GOOGLE_OAUTH_CLIENT_ID --config wrangler.local.toml
   # npx wrangler secret put GOOGLE_OAUTH_CLIENT_SECRET --config wrangler.local.toml
   ```
5. **Deploy:**
   ```bash
   npx wrangler deploy --config wrangler.local.toml
   ```

---

## Documentation (English)

| Guide | Audience | Link |
| :--- | :--- | :--- |
| **AI-Assisted Setup Guide** | Non-technical users who want an AI assistant to install & configure everything | [docs/en/AI_SETUP_GUIDE.md](./docs/en/AI_SETUP_GUIDE.md) |
| **Manual Google OAuth & Cloudflare Deploy** | Developers & self-hosters configuring Google Cloud Console + Wrangler | [docs/en/SETUP_GOOGLE_SHEETS.md](./docs/en/SETUP_GOOGLE_SHEETS.md) |
| **Connect Official Bitwarden Clients** | End users connecting Google Drive & Chrome / Desktop / Mobile / 2FA | [docs/en/CONNECT_BITWARDEN_CLIENTS.md](./docs/en/CONNECT_BITWARDEN_CLIENTS.md) |
| **Security Policy & Vulnerability Reporting** | Security auditors & contributors | [SECURITY.md](./SECURITY.md) |
| **Cryptography & Security Specification** | Security researchers reviewing threat model, KDF, AAD & 2FA | [docs/en/SECURITY_SPEC.md](./docs/en/SECURITY_SPEC.md) |
| **AI Security & Architecture Audit Brief** | Independent AI or human reviewers auditing rules & source code | [docs/en/AI_AUDIT_BRIEF.md](./docs/en/AI_AUDIT_BRIEF.md) |

*(Vietnamese documentation starts at [README.vi.md](./README.vi.md).)*

---

## Monorepo Structure

| Package / App | Purpose |
| :--- | :--- |
| `apps/bitwarden-worker` | **Hugo Password Manager** — Bitwarden-compatible Cloudflare Worker + D1 + BYO Google Sheets Web Portal |
| `packages/crypto-core` | Shared pure-TS Web Crypto / `@noble/hashes` primitives (RFC 6238 TOTP, AES-256-GCM, Argon2id, HKDF) |
| `packages/shared-types` | Shared Zod schemas & TypeScript contracts |
| `packages/vault-client` | Custom Zero-Knowledge client SDK (experimental custom client track) |
| `apps/worker` | Standalone custom-protocol Cloudflare Worker API (experimental custom client track) |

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
