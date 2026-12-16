🌐 **English** | [Tiếng Việt](../vi/SETUP_GOOGLE_SHEETS.md) · [← Back to README](../../README.md)

# Manual Setup Guide: Google OAuth2 (BYO Google Sheet) & Cloudflare Deploy

This guide walks you through deploying **Hugo Password Manager** (`apps/bitwarden-worker`) onto your own **Cloudflare Workers + Cloudflare D1** account in **Bring-Your-Own Google Sheets** mode: every user signs in with their own Google account on the Web Portal, picks or creates **their own folder and Google Sheet** on their Google Drive, and connects official **Bitwarden** clients.

---

## Step 1: Create a Google OAuth 2.0 Web Client ID

1. Open [Google Cloud Console](https://console.cloud.google.com/) and create a new project (for example: `hugo-password-manager`).
2. Go to **APIs & Services → Library**, and enable **both** APIs:
   - **Google Drive API**
   - **Google Sheets API**
3. Go to **APIs & Services → OAuth consent screen**:
   - Choose **External** (for personal Gmail, family, or public users) or **Internal** (for an internal Google Workspace organization).
   - Set **App name** to `Hugo Password Manager` and enter your support email.
   - Under **Scopes**, add only the minimum 3 scopes:
     - `openid`
     - `email`
     - `https://www.googleapis.com/auth/drive.file` *(restricts access strictly to files/folders created by Hugo Password Manager or explicitly selected by the user)*
   - **Important for multi-user / shared servers:** While the app status is **Testing**, Google limits login to emails explicitly listed under **Test users** (max 100). Click **Publish App** when you want anyone to be able to connect their Google Drive without manual allowlisting.
4. Go to **APIs & Services → Credentials → Create Credentials → OAuth client ID**:
   - Application type: **Web application**.
   - **Authorized redirect URIs**: add your Cloudflare Worker callback URL:
     ```text
     https://sheetwarden.<your-subdomain>.workers.dev/portal/auth/google/callback
     ```
     *(If testing locally with `wrangler dev`, also add `http://localhost:8787/portal/auth/google/callback`.)*
5. Save your **Client ID** (`GOOGLE_OAUTH_CLIENT_ID`) and **Client Secret** (`GOOGLE_OAUTH_CLIENT_SECRET`).

---

## Step 2: Configure Local Wrangler & Provision Cloudflare D1

Inside `apps/bitwarden-worker`:

1. Copy the template config to `wrangler.local.toml` *(already ignored by `.gitignore`, never pushed to Git)*:
   ```bash
   cd apps/bitwarden-worker
   cp wrangler.toml wrangler.local.toml
   ```
2. Authenticate with Cloudflare:
   ```bash
   npx wrangler login
   ```
3. Create the Cloudflare D1 database (Cloudflare Free Tier includes **5,000,000 reads/day** and **100,000 writes/day**):
   ```bash
   npx wrangler d1 create sheetwarden-db
   ```
   Copy the returned `database_id` (and `account_id` if needed) into `apps/bitwarden-worker/wrangler.local.toml`, then apply migrations:
   ```bash
   npx wrangler d1 migrations apply sheetwarden-db --remote --config wrangler.local.toml
   ```
4. Generate strong server cryptographic keys:
   ```bash
   openssl rand -base64 48   # use for JWT_SECRET
   openssl rand -base64 32   # use for SERVER_ENC_KEY
   ```
5. Upload all Secrets to Cloudflare:
   ```bash
   npx wrangler secret put JWT_SECRET --config wrangler.local.toml
   npx wrangler secret put SERVER_ENC_KEY --config wrangler.local.toml
   npx wrangler secret put GOOGLE_OAUTH_CLIENT_ID --config wrangler.local.toml
   npx wrangler secret put GOOGLE_OAUTH_CLIENT_SECRET --config wrangler.local.toml
   ```
   *(Optional: If you only want specific emails allowed to connect, set `ALLOWED_EMAILS = "you@gmail.com,teammate@gmail.com"` inside `wrangler.local.toml`.)*

---

## Step 3: Deploy the Worker & Verify

```bash
cd apps/bitwarden-worker
npx wrangler deploy --config wrangler.local.toml
```

Verify the live deployment:
- Open `https://sheetwarden.<your-subdomain>.workers.dev/health` → expect `{"ok":true,"service":"sheetwarden"}`.
- Open `https://sheetwarden.<your-subdomain>.workers.dev/` → the **Hugo Password Manager Web Portal** appears, ready for Google Drive sign-in.

> Ensure your Google Cloud Console **Authorized redirect URI** matches your deployed `https://<worker-url>/portal/auth/google/callback` verbatim.

---

## Optional: Single-Sheet Mode via Google Service Account

If you strictly want a single-user setup bound to one fixed spreadsheet without Google OAuth login, set `STORAGE_MODE = "google-sheets"` in `wrangler.local.toml` and set the three secrets `GOOGLE_SERVICE_ACCOUNT_EMAIL`, `GOOGLE_SPREADSHEET_ID`, and `GOOGLE_PRIVATE_KEY`.
